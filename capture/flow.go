// Package capture provides what a capture builds the flows it takes with: a
// [Flow] that keeps the answer of its handler, and is served to it as the
// [netflow.TCPFlow], [netflow.UDPFlow] or [netflow.ICMPFlow] of its network,
// [Serve] that runs a handler on one, the [Sessions] that carry the datagrams
// of the UDP and ICMP flows, and the [PacketConn] a UDP session is served as.
//
// A capture supplies what is particular to it: how a connection is accepted or
// refused, in as many of the ways of [netflow.Flow] as it can, and how a
// datagram is read and carried back to its client. What a handler sees of a
// flow, that it is answered once, that it is rejected once left unanswered for
// too long, and that it ends with its handler, is the same for every capture,
// and it is what this package keeps.
package capture

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/internal/flowconn"
)

var (
	// ErrAccepted is the error of an accept of a served flow after the flow
	// was accepted.
	ErrAccepted = errors.New("netflow: flow already accepted")
	// ErrRejected is the error of an accept of a served flow after the flow
	// was refused.
	ErrRejected = errors.New("netflow: flow already rejected")
)

// Flow is a flow whose capture supplies how it is accepted and how it is
// refused, only one of which is called, once.
//
// A handler answers it through the [netflow.Flow] that [Flow.Served] returns,
// a [netflow.TCPFlow], [netflow.UDPFlow] or [netflow.ICMPFlow] by its network.
type Flow struct {
	network        string
	target, client netip.AddrPort
	open           func() (net.Conn, error)
	refuse         Refuse

	mu       sync.Mutex
	answered bool
	conn     net.Conn
}

// Refuse is how a capture refuses a flow, in each of the ways of the flows of
// package netflow. Reject is required; a way left nil is that of Reject, as
// for a capture that cannot refuse a flow so.
type Refuse struct {
	// Reject refuses the flow as [netflow.Flow.Reject] does: tcp resets the
	// client, udp and icmp drop the datagrams of the session.
	Reject func()
	// Drop refuses a tcp flow with no answer at all, as
	// [netflow.TCPFlow.Drop] does; a flow of another network has none.
	Drop func()
	// RejectICMP sends the client the ICMP error e, one the ICMP of the
	// flow can tell, as the RejectICMP of [netflow.UDPFlow] does.
	RejectICMP func(e netflow.ICMPError)
}

// NewFlow returns the flow of network from client to target. Accepting it, as
// [Flow.Served] returns it, calls accept and hands out the conn it returns;
// its Reject, Drop and RejectICMP call those of refuse; only one of them is
// called, once. It panics if refuse has no Reject.
//
// For network "tcp", "udp" or "icmp" the conn is best a [netflow.TCPConn],
// [netflow.UDPConn] or [netflow.ICMPConn]. Where it lacks their methods, the
// accept of the network the handler calls hands it out with them: a Reset
// that does what it can, see [netflow.TCPConn], and a CloseWrite, a
// WriteICMPTo and a WriteICMP that fail with [errors.ErrUnsupported]. The conn
// of a "udp" flow must be a [net.PacketConn].
func NewFlow(network string, target, client netip.AddrPort, accept func() (net.Conn, error), refuse Refuse) *Flow {
	if refuse.Reject == nil {
		panic("capture: NewFlow without a Reject")
	}
	return &Flow{network: network, target: target, client: client, open: accept, refuse: refuse}
}

// Network returns the network of the flow.
func (f *Flow) Network() string { return f.network }

// Target returns the destination of the flow.
func (f *Flow) Target() netip.AddrPort { return f.target }

// Client returns the source of the flow.
func (f *Flow) Client() netip.AddrPort { return f.client }

// accept answers the flow with the conn of the accept of NewFlow. It fails
// with ErrAccepted or ErrRejected once the flow is answered, the latter once
// it is refused in any way, and with the error of accept, which answers the
// flow all the same.
func (f *Flow) accept() (net.Conn, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.answered {
		if f.conn != nil {
			return nil, ErrAccepted
		}
		return nil, ErrRejected
	}
	f.answered = true
	conn, err := f.open()
	if err != nil {
		return nil, err
	}
	f.conn = conn
	return conn, nil
}

// reject refuses the flow with the Reject of its Refuse, unless it is
// answered already.
func (f *Flow) reject() { f.answer(f.refuse.Reject) }

// drop refuses the flow with the Drop of its Refuse, or its Reject without
// one, unless it is answered already.
func (f *Flow) drop() { f.answer(f.refuse.Drop) }

// rejectICMP refuses the flow with the RejectICMP of its Refuse and e, unless
// it is answered already. Without one, or for an e the ICMP of the flow cannot
// tell, ICMPv6 for an IPv6 client, it calls its Reject instead.
func (f *Flow) rejectICMP(e netflow.ICMPError) {
	if flowconn.CheckICMP(e, f.client.Addr().Unmap().Is6()) != nil || f.refuse.RejectICMP == nil {
		f.answer(nil)
		return
	}
	f.answer(func() { f.refuse.RejectICMP(e) })
}

// answer refuses the flow with how, or the Reject of its Refuse if how is nil,
// unless it is answered already.
func (f *Flow) answer(how func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.answered {
		return
	}
	f.answered = true
	if how == nil {
		how = f.refuse.Reject
	}
	how()
}

// expire rejects the flow unless an answer has begun, ending its ctx with
// cancel before the client learns of it; it reports whether it rejected the
// flow.
func (f *Flow) expire(cancel context.CancelFunc) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.answered {
		return false
	}
	f.answered = true
	cancel()
	f.refuse.Reject()
	return true
}

// end rejects the flow if unanswered and closes its accepted conn.
func (f *Flow) end() {
	f.reject()
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.conn != nil {
		f.conn.Close()
	}
}

// Serve runs h on f, as [Flow.Served] returns it, with ctx, as the
// [netflow.Handler] contract has it, and returns once the flow is over: once h
// returned, f is rejected if it was left unanswered, and the conn it was
// accepted with is closed.
//
// An answerTimeout other than 0 bounds how long h may leave f neither
// accepted nor rejected: f is rejected then, and the ctx of h ended first.
// logger, unless nil or a nil [*log.Logger], reports such a flow; a
// flowlog.Logger is one.
//
// Serve runs h on the calling goroutine; a capture that serves its flows at
// once calls it with go.
func Serve(ctx context.Context, h netflow.Handler, f *Flow, answerTimeout time.Duration, logger interface{ Println(v ...any) }) {
	if l, ok := logger.(*log.Logger); ok && l == nil {
		logger = nil
	}
	defer f.end()
	if answerTimeout != 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithCancel(ctx)
		defer cancel()
		timer := time.AfterFunc(answerTimeout, func() {
			if f.expire(cancel) && logger != nil {
				logger.Println(fmt.Sprintf("%s -> %s %s: rejected, left unanswered for %s", f.client, f.network, f.target, answerTimeout))
			}
		})
		defer timer.Stop()
	}
	h.ServeFlow(ctx, f.Served())
}
