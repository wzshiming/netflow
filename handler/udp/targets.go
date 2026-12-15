package udp

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wzshiming/netflow/datagram"
	"github.com/wzshiming/netflow/idle"
	"github.com/wzshiming/netflow/internal/evict"
)

// relayQueueLen is the default of Handler.QueueSize and ProxiedOptions.QueueSize.
const relayQueueLen = 64

// relayMaxTargets is the default of Handler.MaxTargets and ProxiedOptions.MaxTargets.
const relayMaxTargets = 256

// targetSet relays datagrams to targets each through a conn of its own, dialled at the first datagram to it: the targets of a session of a Handler without ListenPacket, and the destinations of a socket of Proxied that dials one conn per destination. K tells the targets apart.
//
// Each target dials and sends on its own goroutine, so a slow one delays no other, and holds queueLen datagrams while it dials or sends; more are dropped. A target whose conn fails to dial, send or receive is dropped, and its next datagram dials again; so is one idle for idleFor, without a datagram either way, and, when the set holds maxTargets and a datagram arrives for one more, one whose last datagram is among the oldest. The ctx of a dial ends once its target is dropped.
//
// The fields before mu are set before the first send and not changed after.
type targetSet[K comparable] struct {
	// ctx is the set's; that of each target derives from it.
	ctx  context.Context
	dial func(ctx context.Context, key K) (net.Conn, error)
	// sourceOf is the address the replies of a target come from, taken once per target.
	sourceOf func(K) net.Addr
	// reply hands on b, which the conn of a target received from source; b is not kept past its return, and an error drops the target.
	reply func(source net.Addr, b []byte) error
	// failed, if not nil, is told the error a target's conn failed with, to dial, send or receive, as the target is dropped for it.
	failed func(key K, err error)
	// touched, if not nil, is called at each datagram relayed either way.
	touched func()
	// idleFor is how long a target may go without a datagram either way.
	idleFor time.Duration
	// queueLen is how many datagrams each target holds.
	queueLen int
	// maxTargets is how many targets may be live at once; zero or negative means no limit.
	maxTargets int
	// failFor, if positive, is how long a failed dial is answered with its error, by send, instead of dialled again.
	failFor time.Duration

	// clock ticks at each datagram relayed either way.
	clock atomic.Uint64

	mu       sync.Mutex
	ended    bool
	live     map[K]*relayTarget
	failures map[K]dialFailure
	workers  sync.WaitGroup
}

// dialFailure is a dial's error, answered instead of dialling until retry.
type dialFailure struct {
	err   error
	retry time.Time
}

// relayTarget is one target of a targetSet: the datagrams queued for it and, once dialled, its conn.
type relayTarget struct {
	queue chan datagram.Queued
	// ctx ends when the target is dropped; conn and closed are guarded by targetSet.mu.
	ctx    context.Context
	cancel context.CancelFunc
	conn   net.Conn
	closed bool
	// active is the tick of the set's clock at the target's last datagram, either way.
	active atomic.Uint64
	// touchIdle restarts the time the target may idle, and stopIdle ends it.
	touchIdle func()
	stopIdle  func() bool
}

// send queues b, which it copies, for the target key, starting the target if it is new. It returns the error of a failed dial of key still answered for failFor, and [net.ErrClosed] once the set is closed.
func (s *targetSet[K]) send(key K, b []byte) error {
	tg, err := s.target(key, nil)
	if err != nil {
		return err
	}
	queued := datagram.Queue(b)
	select {
	case tg.queue <- queued:
	default:
		queued.Release()
	}
	return nil
}

// adopt starts the target key with conn, dialled already, unless the set is closed; the caller closes conn then.
func (s *targetSet[K]) adopt(key K, conn net.Conn) bool {
	_, err := s.target(key, conn)
	return err == nil
}

// target returns the live target key, else starts it, with conn if not nil, else dialling it.
func (s *targetSet[K]) target(key K, conn net.Conn) (*relayTarget, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ended {
		return nil, net.ErrClosed
	}
	// Every send forgets the failures past their retry, not only one to a destination not live.
	if err := s.failedDial(key); err != nil {
		return nil, err
	}
	if tg, ok := s.live[key]; ok {
		tg.active.Store(s.clock.Add(1))
		return tg, nil
	}
	if s.maxTargets > 0 && len(s.live) >= s.maxTargets {
		if idlest, ok := evict.Least(s.live, func(a, b *relayTarget) bool { return a.active.Load() < b.active.Load() }); ok {
			idlest.close()
		}
	}
	if s.live == nil {
		s.live = make(map[K]*relayTarget)
	}
	ctx, cancel := context.WithCancel(s.ctx)
	tg := &relayTarget{queue: make(chan datagram.Queued, s.queueLen), ctx: ctx, cancel: cancel}
	tg.active.Store(s.clock.Add(1))
	tg.touchIdle, tg.stopIdle = idle.After(s.idleFor, func() { s.drop(key, tg) })
	s.live[key] = tg
	s.workers.Go(func() { s.relay(key, tg, conn) })
	return tg, nil
}

// failedDial returns the error of a failed dial of key still answered, forgetting the failures past their retry; the caller holds mu. Without failures, as ever without failFor, it costs nothing.
func (s *targetSet[K]) failedDial(key K) error {
	if len(s.failures) == 0 {
		return nil
	}
	now := time.Now()
	for k, failed := range s.failures {
		if !now.Before(failed.retry) {
			delete(s.failures, k)
		}
	}
	if failed, ok := s.failures[key]; ok {
		return failed.err
	}
	return nil
}

// relay dials tg's conn, unless given one, and sends it tg's queued datagrams until tg is dropped.
func (s *targetSet[K]) relay(key K, tg *relayTarget, conn net.Conn) {
	if conn == nil {
		var err error
		if conn, err = s.dial(tg.ctx, key); err != nil {
			s.dialFailed(key, tg, err)
			return
		}
	}
	if !s.attach(tg, conn) {
		conn.Close()
		return
	}
	s.workers.Go(func() { s.relayReplies(key, tg, conn) })
	for {
		select {
		case queued := <-tg.queue:
			// Touched before the datagram goes, so that what it makes happen comes after.
			s.touch(tg)
			_, err := conn.Write(queued.Data)
			queued.Release()
			if err != nil {
				s.fail(key, tg, err)
				return
			}
		case <-tg.ctx.Done():
			return
		}
	}
}

// attach gives tg its conn, unless tg was dropped meanwhile.
func (s *targetSet[K]) attach(tg *relayTarget, conn net.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if tg.closed {
		return false
	}
	tg.conn = conn
	return true
}

// relayReplies hands each datagram conn receives to reply until conn or reply fails, then drops tg.
func (s *targetSet[K]) relayReplies(key K, tg *relayTarget, conn net.Conn) {
	source := s.sourceOf(key)
	lender := datagram.LendFor(conn)
	defer lender.Close()
	for {
		buf := lender.Get()
		n, err := conn.Read(buf[:])
		if err != nil {
			s.fail(key, tg, err)
			return
		}
		// Touched before the reply is handed on, as a datagram before it is sent.
		s.touch(tg)
		err = s.reply(source, buf[:n])
		lender.Done()
		if err != nil {
			s.drop(key, tg)
			return
		}
	}
}

// touch marks a datagram relayed to or from tg, before it is sent or handed on, so that whatever it makes happen comes after: tg is now the target most recently active, as it is at each datagram arriving for it, and it idles anew.
func (s *targetSet[K]) touch(tg *relayTarget) {
	tg.active.Store(s.clock.Add(1))
	tg.touchIdle()
	if s.touched != nil {
		s.touched()
	}
}

// dialFailed drops tg, whose dial failed with err, remembering err for failFor if tg was still live: at once, so that no datagram starts key anew in between.
func (s *targetSet[K]) dialFailed(key K, tg *relayTarget, err error) {
	s.mu.Lock()
	if s.failFor > 0 && !s.ended && s.live[key] == tg {
		if s.failures == nil {
			s.failures = make(map[K]dialFailure)
		}
		s.failures[key] = dialFailure{err: err, retry: time.Now().Add(s.failFor)}
	}
	s.dropLocked(key, tg)
	s.mu.Unlock()
	s.tell(key, err)
}

// fail drops tg, whose conn failed with err.
func (s *targetSet[K]) fail(key K, tg *relayTarget, err error) {
	s.tell(key, err)
	s.drop(key, tg)
}

func (s *targetSet[K]) tell(key K, err error) {
	if s.failed != nil {
		s.failed(key, err)
	}
}

func (s *targetSet[K]) drop(key K, tg *relayTarget) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dropLocked(key, tg)
}

func (s *targetSet[K]) dropLocked(key K, tg *relayTarget) {
	if s.live[key] == tg {
		delete(s.live, key)
	}
	tg.close()
}

// close stops tg, ending the ctx of its dial, and closes its conn; the caller holds targetSet.mu.
func (tg *relayTarget) close() {
	if tg.closed {
		return
	}
	tg.closed = true
	tg.stopIdle()
	tg.cancel()
	if tg.conn != nil {
		tg.conn.Close()
	}
}

// close drops every target and fails every send after it with net.ErrClosed. It does not wait for the goroutines of the targets: a dial that ignores its ctx returns late, and its conn is closed then.
func (s *targetSet[K]) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ended = true
	for _, tg := range s.live {
		tg.close()
	}
	s.live = nil
}

// wait returns once the goroutines of every target returned, after close.
func (s *targetSet[K]) wait() { s.workers.Wait() }
