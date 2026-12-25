package capture

import (
	"bytes"
	"errors"
	"iter"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wzshiming/netflow/addrport"
	"github.com/wzshiming/netflow/internal/deadline"
	"github.com/wzshiming/netflow/internal/evict"
	"github.com/wzshiming/netflow/internal/positive"
)

// DefaultQueueLen is how many datagrams a session holds for its handler when
// its queue length is not set.
const DefaultQueueLen = 128

// Datagram is a UDP payload or an ICMP message a client sent, and for UDP the
// destination it sent it to.
type Datagram struct {
	Payload []byte
	Target  netip.AddrPort
	// lent is the buffer of payloads Payload is in, if any.
	lent *payloadBuf
}

// payloadBuf holds the payload of a datagram the size most of a bulk transfer
// have, which those of links of 1500 bytes and those of 1280 fill well.
type payloadBuf [2048]byte

// lendFrom is the size from which NewDatagram takes a payloadBuf: a smaller
// payload costs less on its own than the rest of the buffer, held while it is
// queued.
const lendFrom = 512

// payloads are the buffers of the datagrams read or dropped, for those to come.
var payloads = sync.Pool{New: func() any { return new(payloadBuf) }}

// NewDatagram returns the datagram of a copy of payload to target. The copy is
// in a buffer the datagrams share, where it fits one, so that a bulk transfer
// makes no garbage of each: [Session.Deliver] of a datagram dropped, and a
// [PacketConn] that has read one, take it back.
func NewDatagram(payload []byte, target netip.AddrPort) Datagram {
	if len(payload) < lendFrom || len(payload) > len(payloadBuf{}) {
		return Datagram{Payload: bytes.Clone(payload), Target: target}
	}
	buf := payloads.Get().(*payloadBuf)
	return Datagram{Payload: buf[:copy(buf[:], payload)], Target: target, lent: buf}
}

// free takes the buffer of d back, if it is one of payloads; Payload must not
// be used after.
func (d Datagram) free() {
	if d.lent != nil {
		payloads.Put(d.lent)
	}
}

// Session is what a UDP or ICMP flow and its conn share: the datagrams queued
// for the handler, the read deadline, and the end. A conn embeds it for its
// Close and deadlines, and reads with Next.
type Session struct {
	queue chan Datagram
	// queued is signalled once a datagram is queued, for WaitRead.
	queued       chan struct{}
	readDeadline deadline.Deadline
	closed       chan struct{}
	closeOnce    sync.Once
	onClose      func()
	// active is the tick of clock at the session's last datagram, either way.
	active atomic.Uint64
	clock  *atomic.Uint64

	// forward relays the datagrams delivered while none is pending, if set, see Forward.
	forward atomic.Pointer[addrport.ForwardFunc]
	// pending counts the datagrams queued and those read, until the reader comes back for the next: read are the latter.
	pending, read atomic.Int64
}

// NewSession returns a session of no [Sessions], holding queueLen datagrams,
// or [DefaultQueueLen] if queueLen is not positive.
func NewSession(queueLen int) *Session {
	return newSession(queueLen, new(atomic.Uint64), func() {})
}

func newSession(queueLen int, clock *atomic.Uint64, onClose func()) *Session {
	return &Session{
		queue:   make(chan Datagram, positive.Or(queueLen, DefaultQueueLen)),
		queued:  make(chan struct{}, 1),
		closed:  make(chan struct{}),
		onClose: onClose,
		clock:   clock,
	}
}

// Touch marks the session as the one of its Sessions most recently active, as
// a datagram either way does.
func (s *Session) Touch() { s.active.Store(s.clock.Add(1)) }

// Deliver queues d for the handler, dropping it if the queue is full, and
// touches the session. The Payload of a datagram of [NewDatagram] must not be
// used after. With Forward, it relays d itself where it can.
func (s *Session) Deliver(d Datagram) {
	s.Touch()
	if s.forwarded(d) {
		d.free()
		return
	}
	s.pending.Add(1)
	select {
	case s.queue <- d:
		select {
		case s.queued <- struct{}{}:
		default:
		}
	default:
		s.pending.Add(-1)
		d.free()
	}
}

// Forward has Deliver give each datagram to f, in place of queueing it, while
// the reader of the session is done with those before it, see
// [addrport.Forward].
func (s *Session) Forward(f addrport.ForwardFunc) error {
	s.forward.Store(&f)
	return nil
}

// forwarded gives d to the func of Forward, if it may go before the reader, and reports whether that is done with it.
func (s *Session) forwarded(d Datagram) bool {
	f := s.forward.Load()
	if f == nil || s.pending.Load() != 0 || s.Closed() {
		return false
	}
	err := (*f)(d.Payload, d.Target)
	switch {
	case err == nil:
		return true
	case errors.Is(err, errors.ErrUnsupported):
		s.forward.CompareAndSwap(f, nil)
		return false
	}
	return !errors.Is(err, addrport.ErrWouldBlock)
}

// done notes that the reader, which reads or waits again, is done with the datagrams it read.
func (s *Session) done() {
	if s.read.Load() != 0 {
		s.pending.Add(-s.read.Swap(0))
	}
}

// WaitRead waits until Next would not block: a datagram is queued, the
// session is closed or the read deadline passed. A reader that waits so takes
// a buffer to read into only once there is a datagram, rather than hold one
// while the session idles. Its error is the one Next then returns, or nil.
//
// A conn that embeds a Session, as a [PacketConn] does, has it as well, and a
// handler of package netflow that relays datagrams waits with it.
func (s *Session) WaitRead() error {
	s.done()
	for {
		select {
		case <-s.closed:
			return net.ErrClosed
		default:
		}
		if len(s.queue) > 0 {
			return nil
		}
		select {
		case <-s.queued:
		case <-s.closed:
			return net.ErrClosed
		case <-s.readDeadline.Wait():
			return os.ErrDeadlineExceeded
		}
	}
}

// Next returns the next datagram queued; a closed session or a passed read
// deadline fails it, with [net.ErrClosed] or [os.ErrDeadlineExceeded], even
// with datagrams queued.
func (s *Session) Next() (Datagram, error) {
	s.done()
	select {
	case <-s.closed:
		return Datagram{}, net.ErrClosed
	default:
	}
	// The channel of a deadline that has not passed is that of every later
	// deadline set until one passes, so it is taken once.
	passed := s.readDeadline.Wait()
	select {
	case <-passed:
		return Datagram{}, os.ErrDeadlineExceeded
	default:
	}
	select {
	case d := <-s.queue:
		s.read.Add(1)
		return d, nil
	case <-s.closed:
		return Datagram{}, net.ErrClosed
	case <-passed:
		return Datagram{}, os.ErrDeadlineExceeded
	}
}

// Closed reports whether the session was closed.
func (s *Session) Closed() bool {
	select {
	case <-s.closed:
		return true
	default:
		return false
	}
}

// Close ends the session, and removes it from its Sessions: the next datagram
// of its key starts a new one. It is safe to call more than once.
func (s *Session) Close() error {
	s.closeOnce.Do(func() {
		close(s.closed)
		s.onClose()
	})
	return nil
}

// SetDeadline sets the read deadline, as writes never block.
func (s *Session) SetDeadline(t time.Time) error { return s.SetReadDeadline(t) }

// SetReadDeadline sets the deadline of Next.
func (s *Session) SetReadDeadline(t time.Time) error {
	s.readDeadline.Set(t)
	return nil
}

// SetWriteDeadline does nothing, as writes never block.
func (s *Session) SetWriteDeadline(time.Time) error { return nil }

// Sessions are the live sessions of a capture by key, each with a value of
// the capture's own. Its zero value holds no limit and is ready to use.
type Sessions[K comparable, V any] struct {
	// Max is how many sessions may be live at once; starting one more ends
	// one whose last datagram, either way, is among the oldest: the oldest
	// of a sample of them, which costs the same however many are live. Max
	// not positive is no limit.
	Max int
	// QueueLen is how many datagrams a session holds for its handler; not
	// positive is DefaultQueueLen.
	QueueLen int

	mu      sync.Mutex
	stopped bool
	live    map[K]*entry[V]
	// clock orders the sessions by their last datagram.
	clock atomic.Uint64
}

type entry[V any] struct {
	session *Session
	value   V
}

// idler reports whether the last datagram of a's session, either way, is older than that of b's.
func idler[V any](a, b *entry[V]) bool { return a.session.active.Load() < b.session.active.Load() }

// Session returns the live session of key and its value, first starting one
// if none is live: start is called with it, while no session of t starts or
// ends, and returns its value. It may start the flow of the session, but not
// close a session of t.
//
// evicted reports that a session was ended to stay within Max, the one idle
// the longest; its handler finds its conn closed. ok is false once t is
// stopped, without a session.
func (t *Sessions[K, V]) Session(key K, start func(*Session) V) (s *Session, v V, evicted, ok bool) {
	var idlest *Session
	t.mu.Lock()
	e, found := t.live[key]
	if !found {
		if t.stopped {
			t.mu.Unlock()
			return nil, v, false, false
		}
		if t.live == nil {
			t.live = map[K]*entry[V]{}
		}
		if t.Max > 0 && len(t.live) >= t.Max {
			if e, ok := evict.Least(t.live, idler[V]); ok {
				idlest = e.session
			}
		}
		e = &entry[V]{}
		e.session = newSession(t.QueueLen, &t.clock, func() { t.remove(key, e) })
		e.value = start(e.session)
		t.live[key] = e
	}
	t.mu.Unlock()
	if idlest != nil {
		idlest.Close()
	}
	return e.session, e.value, idlest != nil, true
}

// remove drops e, if it is still the session of key.
func (t *Sessions[K, V]) remove(key K, e *entry[V]) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.live[key] == e {
		delete(t.live, key)
	}
}

// Len returns how many sessions are live.
func (t *Sessions[K, V]) Len() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.live)
}

// All returns the live sessions and their values, as they were when it was
// called.
func (t *Sessions[K, V]) All() iter.Seq2[*Session, V] {
	t.mu.Lock()
	live := make([]*entry[V], 0, len(t.live))
	for _, e := range t.live {
		live = append(live, e)
	}
	t.mu.Unlock()
	return func(yield func(*Session, V) bool) {
		for _, e := range live {
			if !yield(e.session, e.value) {
				return
			}
		}
	}
}

// Stop closes the live sessions and refuses new ones; [Sessions.Session]
// reports !ok from then on. Reset readies t for new sessions again.
func (t *Sessions[K, V]) Stop() {
	t.mu.Lock()
	t.stopped = true
	live := make([]*Session, 0, len(t.live))
	for _, e := range t.live {
		live = append(live, e.session)
	}
	t.mu.Unlock()
	for _, s := range live {
		s.Close()
	}
}

// Reset readies stopped sessions to start new ones.
func (t *Sessions[K, V]) Reset() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.stopped = false
}
