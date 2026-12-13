// Package udp provides a [netflow.Handler] that relays the datagrams of a UDP
// session to their targets and the replies back to the client.
//
// Register a [Handler] on a [netflow.ServeMux] for the "udp" network; the
// package registers nothing itself:
//
//	mux.Handle("udp", "", &udp.Handler{ListenPacket: lc.ListenPacket})
package udp

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/internal/connwrap"
	"github.com/wzshiming/netflow/internal/datagram"
	"github.com/wzshiming/netflow/internal/evict"
	"github.com/wzshiming/netflow/internal/idle"
	"github.com/wzshiming/netflow/internal/positive"
)

var _ netflow.Handler = (*Handler)(nil)

// A Handler serves a UDP session by relaying its datagrams to their targets and
// the replies back to the client. It rejects the flows of other networks.
//
// With ListenPacket set, it relays a session full cone, through one socket.
// Without, it relays through a conn per target, dialled with DialContext; the
// zero value is so a Handler that dials each target with the zero [net.Dialer].
type Handler struct {
	// DialContext dials a conn per target, with network "udp", when
	// ListenPacket is nil. If both are nil, each target is dialled with the
	// zero [net.Dialer].
	//
	// The Handler uses a dialled conn as a datagram conn: one Write per
	// datagram, which as that of any [io.Writer] may not keep the datagram
	// past its return, each Read taken as one reply into a buffer that
	// holds any datagram, 65535 bytes, and Close. It calls no other method.
	DialContext netflow.DialFunc

	// ListenPacket, if not nil, relays a session full cone: through one
	// socket it opens, with network "udp4" or "udp6" by the family of the
	// client, which sends the datagrams of the session to every target and
	// delivers those it receives from any source.
	ListenPacket netflow.ListenPacketFunc

	// IdleTimeout is how long a session may last without a datagram either
	// way to any target, and how long a target dialled through DialContext
	// is kept without a datagram either way to it. If zero or negative, it
	// is 60 seconds.
	IdleTimeout time.Duration

	// QueueSize is how many datagrams a target dialled through DialContext
	// holds while it dials or sends; more are dropped. If zero or negative,
	// it is 64.
	QueueSize int

	// MaxTargets is how many targets a session relayed through DialContext
	// may hold at once; a datagram to one more drops a target whose last
	// datagram, either way, is among the oldest, as capture.Sessions ends a
	// session. If zero, it is 256; if negative, there is no limit.
	MaxTargets int
}

// ServeFlow accepts the UDP session f and relays it until it idles, its conn
// fails or ctx ends, and then closes the session and every conn or socket it
// opened. The ctx of its dials and listens carries the client of the flow, as
// [netflow.ClientAddr] returns it.
//
// With ListenPacket set, the socket of the session sends its datagrams to their
// targets, and every datagram the socket receives goes to the client from its
// source. A failed listen ends the session.
//
// Without ListenPacket, each target the session sends to gets its own dialled
// conn, its datagrams relayed one for one and the replies sent back from that
// target. A failed dial or conn drops the datagrams of that target until the
// next one dials again, and one that failed with an ICMP error, as
// [netflow.ICMPErrorOf] finds it, has the client told so with the WriteICMPTo
// of [netflow.UDPConn], as it would be without the relay: as the target refused
// a datagram, or as it or its network cannot be reached, or as a DialContext
// through a proxy tells with a [netflow.ICMPError]; a UDP socket of package net
// is told of neither a refused datagram nor a network that cannot be reached on
// Windows, and tells the relay nothing there. A session holds at most
// MaxTargets such targets, dropping one of the idlest for one more, and drops a target
// idle for IdleTimeout: the conn of a dropped target is closed, a dial of it
// still under way has its ctx ended, and its next datagram dials again.
func (h *Handler) ServeFlow(ctx context.Context, f netflow.Flow) {
	uf, ok := netflow.AsUDP(f)
	if !ok {
		f.Reject()
		return
	}
	conn, err := uf.AcceptUDP()
	if err != nil {
		return
	}
	defer conn.Close()
	ctx = netflow.WithClientAddr(ctx, net.UDPAddrFromAddrPort(f.Client()))
	if h.ListenPacket != nil {
		h.serveCone(ctx, conn, f.Client())
		return
	}
	dial := connwrap.DialOrZero(h.DialContext)
	relaySession(ctx, conn, h.idle(), h.queueLen(), h.maxTargets(), func(ctx context.Context, target string) (net.Conn, error) {
		return dial(ctx, "udp", target)
	})
}

func (h *Handler) idle() time.Duration {
	return positive.Or(h.IdleTimeout, 60*time.Second)
}

func (h *Handler) queueLen() int {
	return positive.Or(h.QueueSize, relayQueueLen)
}

func (h *Handler) maxTargets() int {
	return cmp.Or(h.MaxTargets, relayMaxTargets)
}

// serveCone relays conn, the session of client, through one socket from h.ListenPacket until conn or the socket fails, ctx ends or the session idles.
func (h *Handler) serveCone(ctx context.Context, conn net.Conn, client netip.AddrPort) {
	session, ok := conn.(net.PacketConn)
	if !ok {
		return
	}
	network := "udp6"
	if client.Addr().Unmap().Is4() {
		network = "udp4"
	}
	remote, err := h.ListenPacket(ctx, network, ":0")
	if err != nil {
		return
	}
	end := sync.OnceFunc(func() {
		conn.Close()
		remote.Close()
	})
	stop := context.AfterFunc(ctx, end)
	defer stop()
	touch, stopIdle := idle.After(h.idle(), end)
	defer stopIdle()
	var replies sync.WaitGroup
	replies.Go(func() {
		defer end()
		relayPackets(remote, session, touch)
	})
	relayPackets(session, remote, touch)
	end()
	replies.Wait()
}

// relayPackets writes every datagram read from src to dst, addressed as src reported it, until src fails or dst is closed; a datagram dst refuses is dropped.
func relayPackets(src, dst net.PacketConn, touch func()) {
	lender := datagram.LendFor(src)
	defer lender.Close()
	for {
		buf := lender.Get()
		n, addr, err := src.ReadFrom(buf[:])
		if err != nil {
			return
		}
		_, err = dst.WriteTo(buf[:n], addr)
		lender.Done()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		touch()
	}
}

// relayQueueLen is the default of Handler.QueueSize.
const relayQueueLen = 64

// relayMaxTargets is the default of Handler.MaxTargets.
const relayMaxTargets = 256

// relaySession sends each datagram of conn, a UDP session's, to the remote dial opened for its target on the target's first datagram, and each remote's replies back from its target, until conn fails, ctx ends or idleFor passes without a datagram either way; it then closes conn and every remote.
// Each target dials and sends on its own goroutine, so a slow one delays no other; a remote failing to dial, send or receive is dropped alone, and its target's next datagram dials again.
// A target holds queueLen datagrams while it dials or sends; more are dropped.
// A target is dropped as well once idleFor passes without a datagram either way to it, and, when the session holds maxTargets and a datagram arrives for one more, if its last datagram is among the oldest; a negative maxTargets is no limit.
// dial's ctx ends once its target is dropped.
func relaySession(ctx context.Context, conn netflow.UDPConn, idleFor time.Duration, queueLen, maxTargets int, dial func(ctx context.Context, target string) (net.Conn, error)) {
	s := &sessionRelay{ctx: ctx, conn: conn, dial: dial, idleFor: idleFor, queueLen: queueLen, maxTargets: maxTargets, targets: make(map[netip.AddrPort]*sessionTarget)}
	stop := context.AfterFunc(ctx, s.end)
	defer stop()
	touch, stopIdle := idle.After(idleFor, s.end)
	defer stopIdle()
	s.touch = touch
	s.relayQueries()
	s.end()
	s.workers.Wait()
}

type sessionRelay struct {
	// ctx is the session's; each target's derives from it.
	ctx   context.Context
	conn  netflow.UDPConn
	dial  func(ctx context.Context, target string) (net.Conn, error)
	touch func()
	// idleFor is how long a target may go without a datagram either way.
	idleFor time.Duration
	// queueLen is how many datagrams each target holds.
	queueLen int
	// maxTargets is how many targets may be live at once; negative means no limit.
	maxTargets int
	// clock ticks at each datagram relayed either way.
	clock atomic.Uint64

	mu      sync.Mutex
	ended   bool
	targets map[netip.AddrPort]*sessionTarget
	workers sync.WaitGroup
}

// queuedSize is the most bytes of a datagram that is queued in a pooled buffer: more than a datagram of any usual MTU takes.
const queuedSize = 2048

var queuedPool = sync.Pool{New: func() any { return new([queuedSize]byte) }}

// queued is a datagram queued for its target.
type queued struct {
	data []byte
	// buf is the pooled buffer that holds data, nil for a datagram too long for one.
	buf *[queuedSize]byte
}

// queue returns a copy of datagram to queue.
func queue(datagram []byte) queued {
	if len(datagram) > queuedSize {
		return queued{data: bytes.Clone(datagram)}
	}
	buf := queuedPool.Get().(*[queuedSize]byte)
	return queued{data: buf[:copy(buf[:], datagram)], buf: buf}
}

// release gives the buffer of q back, once nothing reads its data any more.
func (q queued) release() {
	if q.buf != nil {
		queuedPool.Put(q.buf)
	}
}

// sessionTarget is one target of a session: the datagrams queued for it and, once dialled, its remote.
type sessionTarget struct {
	queue chan queued
	// ctx ends when the target is dropped; remote and closed are guarded by sessionRelay.mu.
	ctx    context.Context
	cancel context.CancelFunc
	remote net.Conn
	closed bool
	// active is the tick of the session's clock at the target's last datagram, either way.
	active atomic.Uint64
	// touchIdle restarts the time the target may idle, and stopIdle ends it.
	touchIdle func()
	stopIdle  func() bool
}

func (s *sessionRelay) relayQueries() {
	lender := datagram.LendFor(s.conn)
	defer lender.Close()
	for {
		buf := lender.Get()
		n, addr, err := s.conn.ReadFrom(buf[:])
		if err != nil {
			return
		}
		udpAddr, ok := addr.(*net.UDPAddr)
		if !ok {
			lender.Done()
			continue
		}
		tg := s.target(udpAddr.AddrPort())
		if tg == nil {
			return
		}
		datagram := queue(buf[:n])
		lender.Done()
		select {
		case tg.queue <- datagram:
		default:
			datagram.release()
		}
	}
}

// target returns the session's target at addr, starting it if new; nil once the session ended.
// A new target beyond maxTargets first drops one whose last datagram is among the oldest.
func (s *sessionRelay) target(addr netip.AddrPort) *sessionTarget {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ended {
		return nil
	}
	if tg, ok := s.targets[addr]; ok {
		tg.active.Store(s.clock.Add(1))
		return tg
	}
	if s.maxTargets > 0 && len(s.targets) >= s.maxTargets {
		if idlest, ok := evict.Least(s.targets, func(a, b *sessionTarget) bool { return a.active.Load() < b.active.Load() }); ok {
			idlest.close()
		}
	}
	ctx, cancel := context.WithCancel(s.ctx)
	tg := &sessionTarget{queue: make(chan queued, s.queueLen), ctx: ctx, cancel: cancel}
	tg.active.Store(s.clock.Add(1))
	tg.touchIdle, tg.stopIdle = idle.After(s.idleFor, func() { s.drop(addr, tg) })
	s.targets[addr] = tg
	s.workers.Go(func() { s.relayTarget(addr, tg) })
	return tg
}

// relayTarget dials tg's remote and sends it tg's queued datagrams until tg is dropped.
func (s *sessionRelay) relayTarget(addr netip.AddrPort, tg *sessionTarget) {
	remote, err := s.dial(tg.ctx, addr.String())
	if err != nil {
		s.failed(addr, err)
		s.drop(addr, tg)
		return
	}
	if !s.attach(tg, remote) {
		remote.Close()
		return
	}
	s.workers.Go(func() { s.relayReplies(addr, tg, remote) })
	for {
		select {
		case datagram := <-tg.queue:
			_, err := remote.Write(datagram.data)
			datagram.release()
			if err != nil {
				s.failed(addr, err)
				s.drop(addr, tg)
				return
			}
			s.touched(tg)
		case <-tg.ctx.Done():
			return
		}
	}
}

// attach gives tg its remote, unless tg was dropped meanwhile.
func (s *sessionRelay) attach(tg *sessionTarget, remote net.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if tg.closed {
		return false
	}
	tg.remote = remote
	return true
}

func (s *sessionRelay) relayReplies(addr netip.AddrPort, tg *sessionTarget, remote net.Conn) {
	defer s.drop(addr, tg)
	src := net.UDPAddrFromAddrPort(addr)
	lender := datagram.LendFor(remote)
	defer lender.Close()
	for {
		buf := lender.Get()
		n, err := remote.Read(buf[:])
		if err != nil {
			s.failed(addr, err)
			return
		}
		_, err = s.conn.WriteTo(buf[:n], src)
		lender.Done()
		if err != nil {
			return
		}
		s.touched(tg)
	}
}

// touched marks a datagram relayed to or from tg: tg is now the session's target most recently active, as it is at each datagram arriving for it, and it and the session idle anew.
func (s *sessionRelay) touched(tg *sessionTarget) {
	tg.active.Store(s.clock.Add(1))
	tg.touchIdle()
	s.touch()
}

// failed tells the client, with an ICMP error, that its datagrams to addr met one, as err of the conn of addr tells.
func (s *sessionRelay) failed(addr netip.AddrPort, err error) {
	if e, ok := netflow.ICMPErrorOf(err); ok {
		s.conn.WriteICMPTo(e, addr)
	}
}

func (s *sessionRelay) drop(addr netip.AddrPort, tg *sessionTarget) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.targets[addr] == tg {
		delete(s.targets, addr)
	}
	tg.close()
}

// close stops tg, ending the ctx of its dial, and closes its remote; the caller holds sessionRelay.mu.
func (tg *sessionTarget) close() {
	if tg.closed {
		return
	}
	tg.closed = true
	tg.stopIdle()
	tg.cancel()
	if tg.remote != nil {
		tg.remote.Close()
	}
}

func (s *sessionRelay) end() {
	s.conn.Close()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ended = true
	for _, tg := range s.targets {
		tg.close()
	}
	s.targets = nil
}
