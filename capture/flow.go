// Package capture provides what a capture builds the flows it takes with: a
// [Flow] that keeps the answer of its handler, [Serve] that runs a handler on
// one, the [Sessions] that carry the datagrams of the UDP and ICMP flows, and
// the [PacketConn] a UDP session is served as.
//
// A capture supplies what is particular to it: how a connection is accepted
// or refused, and how a datagram is read and carried back to its client. What a handler sees of
// a flow, that it is answered once, that it is rejected once left unanswered
// for too long, and that it ends with its handler, is the same for every
// capture, and it is what this package keeps.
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
	"github.com/wzshiming/netflow/flowlog"
)

var (
	// ErrAccepted is the error of an Accept after the flow was accepted.
	ErrAccepted = errors.New("netflow: flow already accepted")
	// ErrRejected is the error of an Accept after the flow was rejected.
	ErrRejected = errors.New("netflow: flow already rejected")
)

// Flow is a [netflow.Flow] whose capture supplies how it is accepted and how
// it is rejected, each of which is called at most once, and only one of them.
type Flow struct {
	network        string
	target, client netip.AddrPort
	accept         func() (net.Conn, error)
	reject         func()

	mu       sync.Mutex
	answered bool
	conn     net.Conn
}

var _ netflow.Flow = (*Flow)(nil)

// NewFlow returns the flow of network from client to target. Its Accept
// calls accept and hands out the conn it returns, its Reject calls reject;
// neither is called with the other, or twice.
func NewFlow(network string, target, client netip.AddrPort, accept func() (net.Conn, error), reject func()) *Flow {
	return &Flow{network: network, target: target, client: client, accept: accept, reject: reject}
}

// Network returns the network of the flow.
func (f *Flow) Network() string { return f.network }

// Target returns the destination of the flow.
func (f *Flow) Target() netip.AddrPort { return f.target }

// Client returns the source of the flow.
func (f *Flow) Client() netip.AddrPort { return f.client }

// Accept answers the flow with the conn of the accept of [NewFlow]. It fails
// with [ErrAccepted] or [ErrRejected] once the flow is answered, and with the
// error of accept, which answers the flow all the same.
func (f *Flow) Accept() (net.Conn, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.answered {
		if f.conn != nil {
			return nil, ErrAccepted
		}
		return nil, ErrRejected
	}
	f.answered = true
	conn, err := f.accept()
	if err != nil {
		return nil, err
	}
	f.conn = conn
	return conn, nil
}

// Reject refuses the flow with the reject of [NewFlow], unless it is answered
// already.
func (f *Flow) Reject() {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.answered {
		f.answered = true
		f.reject()
	}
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
	f.reject()
	return true
}

// end rejects the flow if unanswered and closes its accepted conn.
func (f *Flow) end() {
	f.Reject()
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.conn != nil {
		f.conn.Close()
	}
}

// Serve runs h on f with ctx, as the [netflow.Handler] contract has it, and
// returns once the flow is over: once h returned, f is rejected if it was left
// unanswered, and the conn it was accepted with is closed.
//
// An answerTimeout other than 0 bounds how long h may leave f neither
// accepted nor rejected: f is rejected then, and the ctx of h ended first.
// logger, unless nil or a nil [*log.Logger], reports such a flow.
//
// Serve runs h on the calling goroutine; a capture that serves its flows at
// once calls it with go.
func Serve(ctx context.Context, h netflow.Handler, f *Flow, answerTimeout time.Duration, logger flowlog.Logger) {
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
	h.ServeFlow(ctx, f)
}
