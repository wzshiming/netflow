package flowtest

import (
	"bytes"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync"
	"time"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/internal/addrport"
	"github.com/wzshiming/netflow/internal/deadline"
	"github.com/wzshiming/netflow/internal/flowconn"
)

var _ netflow.UDPConn = (*Session)(nil)

// A Session is a double of the conn the Accept of a udp flow returns, a
// [netflow.UDPConn]. The handler reads with ReadFrom what the test sends with
// Send, and the test takes with NextReply what the handler writes with WriteTo,
// and with Unreached the errors it sends with Unreachable. As the conn of a
// real session, it is also a conn connected to the target, with Read and Write,
// and its reads keep a deadline.
type Session struct {
	client, target netip.AddrPort
	sent, replies  queue
	readDeadline   deadline.Deadline
	closed         chan struct{}
	closeOnce      sync.Once

	mu        sync.Mutex
	unreached []Unreached
}

// Unreached is a Destination Unreachable error a handler sent the client of a
// [Session]: about the datagrams it sent to Target, of Code.
type Unreached struct {
	Target netip.AddrPort
	Code   netflow.UnreachableCode
}

// NewSession returns a new, open session of client, whose flow has the target
// target.
func NewSession(client, target netip.AddrPort) *Session {
	return &Session{
		client:  client,
		target:  target,
		sent:    queue{ready: make(chan struct{})},
		replies: queue{ready: make(chan struct{})},
		closed:  make(chan struct{}),
	}
}

// Send queues b as a datagram the client sends to the address to. It never
// blocks.
func (s *Session) Send(b []byte, to netip.AddrPort) {
	s.sent.push(datagram{bytes.Clone(b), to})
}

// NextReply returns the oldest datagram not yet taken that WriteTo delivered,
// and its source, an IPv4-mapped one as IPv4. It waits up to wait for one; ok
// is false if none came.
func (s *Session) NextReply(wait time.Duration) (b []byte, from netip.AddrPort, ok bool) {
	timer := time.NewTimer(wait)
	defer timer.Stop()
	for {
		d, ready, ok := s.replies.pop()
		if ok {
			return d.data, d.addr, true
		}
		select {
		case <-ready:
		case <-timer.C:
			return nil, netip.AddrPort{}, false
		}
	}
}

// Closed reports whether Close was called.
func (s *Session) Closed() bool {
	select {
	case <-s.closed:
		return true
	default:
		return false
	}
}

// ReadFrom returns the oldest datagram Send queued and its destination as a
// [*net.UDPAddr], blocking until there is one. Once the session is closed it
// returns [net.ErrClosed], and once the read deadline passed
// [os.ErrDeadlineExceeded], even with datagrams queued.
func (s *Session) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		select {
		case <-s.closed:
			return 0, nil, net.ErrClosed
		default:
		}
		select {
		case <-s.readDeadline.Wait():
			return 0, nil, os.ErrDeadlineExceeded
		default:
		}
		d, ready, ok := s.sent.pop()
		if ok {
			return copy(b, d.data), net.UDPAddrFromAddrPort(d.addr), nil
		}
		select {
		case <-ready:
		case <-s.closed:
			return 0, nil, net.ErrClosed
		case <-s.readDeadline.Wait():
			return 0, nil, os.ErrDeadlineExceeded
		}
	}
}

// WriteTo delivers b to the client as a datagram from addr, which must be a
// [*net.UDPAddr]. It never blocks.
func (s *Session) WriteTo(b []byte, addr net.Addr) (int, error) {
	src, ok := addr.(*net.UDPAddr)
	if !ok {
		return 0, fmt.Errorf("flowtest: write udp from %v: not a *net.UDPAddr", addr)
	}
	if s.Closed() {
		return 0, net.ErrClosed
	}
	s.replies.push(datagram{bytes.Clone(b), addrport.Unmap(src.AddrPort())})
	return len(b), nil
}

// Unreachable records that the client was sent an ICMP error of code about
// its datagrams to target, an IPv4-mapped one as IPv4. It fails for a code
// other than the constants of [netflow.UnreachableCode], and once the session
// is closed with [net.ErrClosed].
func (s *Session) Unreachable(target netip.AddrPort, code netflow.UnreachableCode) error {
	if err := flowconn.CheckCode(code); err != nil {
		return err
	}
	if s.Closed() {
		return net.ErrClosed
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.unreached = append(s.unreached, Unreached{addrport.Unmap(target), code})
	return nil
}

// Unreached returns the errors Unreachable recorded, oldest first.
func (s *Session) Unreached() []Unreached {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Unreached(nil), s.unreached...)
}

// Close ends the session. It may be called more than once.
func (s *Session) Close() error {
	s.closeOnce.Do(func() { close(s.closed) })
	return nil
}

// LocalAddr returns the target of the flow, as a [*net.UDPAddr].
func (s *Session) LocalAddr() net.Addr { return net.UDPAddrFromAddrPort(s.target) }

// RemoteAddr returns the client, as a [*net.UDPAddr].
func (s *Session) RemoteAddr() net.Addr { return net.UDPAddrFromAddrPort(s.client) }

// Read returns the oldest datagram Send queued, whatever its destination, as
// ReadFrom does.
func (s *Session) Read(b []byte) (int, error) {
	n, _, err := s.ReadFrom(b)
	return n, err
}

// Write delivers b to the client as a datagram from the target of the flow,
// as WriteTo does.
func (s *Session) Write(b []byte) (int, error) {
	return s.WriteTo(b, net.UDPAddrFromAddrPort(s.target))
}

// SetDeadline sets the read deadline, as writes never block.
func (s *Session) SetDeadline(t time.Time) error { return s.SetReadDeadline(t) }

// SetReadDeadline sets the deadline of Read and ReadFrom: the zero time clears
// it.
func (s *Session) SetReadDeadline(t time.Time) error {
	s.readDeadline.Set(t)
	return nil
}

// SetWriteDeadline does nothing, as writes never block.
func (s *Session) SetWriteDeadline(time.Time) error { return nil }

// datagram is a payload and the address it was sent to or from.
type datagram struct {
	data []byte
	addr netip.AddrPort
}

// queue is an unbounded FIFO of datagrams whose ready channel is closed and replaced on every push.
type queue struct {
	mu    sync.Mutex
	items []datagram
	ready chan struct{}
}

func (q *queue) push(d datagram) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.items = append(q.items, d)
	close(q.ready)
	q.ready = make(chan struct{})
}

// pop removes the oldest datagram; with none, ok is false and ready is closed by the next push.
func (q *queue) pop() (d datagram, ready <-chan struct{}, ok bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.items) == 0 {
		return datagram{}, q.ready, false
	}
	d = q.items[0]
	q.items = q.items[1:]
	return d, nil, true
}
