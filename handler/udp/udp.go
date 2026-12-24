// Package udp provides a [netflow.Handler] that relays the datagrams of a UDP
// session to their targets and the replies back to the client.
//
// Register a [Handler] on a [netflow.ServeMux] for the "udp" network; the
// package registers nothing itself:
//
//	mux.Handle("udp", "", &udp.Handler{ListenPacket: lc.ListenPacket})
//
// [Proxied] and [Split] return what a Handler listens with: the sockets of a
// session relayed through the conns of a dialer, as through a proxy, and those
// of a session that sends datagrams a match reports another way.
package udp

import (
	"cmp"
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/addrport"
	"github.com/wzshiming/netflow/datagram"
	"github.com/wzshiming/netflow/idle"
	"github.com/wzshiming/netflow/internal/connwrap"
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
func (h *Handler) serveCone(ctx context.Context, conn netflow.UDPConn, client netip.AddrPort) {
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
	touch, stop := idle.Bind(ctx, h.idle(), end)
	defer stop()
	var replies sync.WaitGroup
	replies.Go(func() {
		defer end()
		relayPackets(remote, conn, touch)
	})
	// Where both can, the datagrams of the client go to remote as they are captured, with no other goroutine to wake, once the first was relayed: that opens or dials what remote writes to. The error is that they cannot.
	var opened atomic.Bool
	_ = addrport.Forward(conn, func(p []byte, target netip.AddrPort) error {
		if !opened.Load() {
			return addrport.ErrWouldBlock
		}
		_, err := addrport.TryWriteTo(remote, p, target)
		if err == nil {
			touch()
		}
		return err
	})
	relayPackets(conn, remote, func() {
		opened.Store(true)
		touch()
	})
	end()
	replies.Wait()
}

// relayPackets writes every datagram read from src to dst, addressed as src reported it, until src fails or dst is closed; a datagram dst refuses is dropped.
func relayPackets(src, dst net.PacketConn, touch func()) {
	lender := datagram.LendFor(src)
	defer lender.Close()
	for {
		buf := lender.Get()
		n, addr, err := addrport.ReadFrom(src, buf[:])
		if err != nil {
			return
		}
		_, err = addrport.WriteTo(dst, buf[:n], addr)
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

// relaySession sends each datagram of conn, a UDP session's, to a conn dial opens for its target at the target's first datagram, and the replies of each back from its target, until conn fails, ctx ends or idleFor passes without a datagram either way; it then closes conn and the conn of every target. The targets are those of a [targetSet] of queueLen, maxTargets and idleFor, a negative maxTargets no limit; a target whose conn fails with an ICMP error, as [netflow.ICMPErrorOf] finds it, has the client told so.
func relaySession(ctx context.Context, conn netflow.UDPConn, idleFor time.Duration, queueLen, maxTargets int, dial func(ctx context.Context, target string) (net.Conn, error)) {
	targets := &targetSet[netip.AddrPort]{
		ctx:      ctx,
		dial:     func(ctx context.Context, target netip.AddrPort) (net.Conn, error) { return dial(ctx, target.String()) },
		sourceOf: func(target netip.AddrPort) net.Addr { return net.UDPAddrFromAddrPort(target) },
		reply: func(source net.Addr, b []byte) error {
			_, err := conn.WriteTo(b, source)
			return err
		},
		failed: func(target netip.AddrPort, err error) {
			if e, ok := netflow.ICMPErrorOf(err); ok {
				conn.WriteICMPTo(e, target)
			}
		},
		idleFor:    idleFor,
		queueLen:   queueLen,
		maxTargets: maxTargets,
	}
	end := func() {
		conn.Close()
		targets.close()
	}
	touch, stop := idle.Bind(ctx, idleFor, end)
	defer stop()
	targets.touched = touch
	relayQueries(conn, targets)
	end()
	targets.wait()
}

// relayQueries sends each datagram of conn to its target in targets, until conn fails or targets is closed.
func relayQueries(conn netflow.UDPConn, targets *targetSet[netip.AddrPort]) {
	lender := datagram.LendFor(conn)
	defer lender.Close()
	for {
		buf := lender.Get()
		n, addr, err := addrport.ReadFrom(conn, buf[:])
		if err != nil {
			return
		}
		if addr.IsValid() {
			err = targets.send(addr, buf[:n])
		}
		lender.Done()
		if err != nil {
			return
		}
	}
}
