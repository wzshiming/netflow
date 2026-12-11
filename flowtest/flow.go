// Package flowtest provides utilities for testing flow handlers: doubles of
// what a netflow.Handler is served, a [Flow] and, as the conn of a UDP session,
// a [Session].
package flowtest

import (
	"errors"
	"net"
	"net/netip"
	"sync"
)

// A Flow is a double of netflow.Flow whose Accept returns the conn it was built
// with.
type Flow struct {
	network        string
	client, target netip.AddrPort
	conn           net.Conn

	mu       sync.Mutex
	accepted bool
	rejected bool
}

// NewFlow returns a new flow of network, which is "tcp", "udp" or "icmp", to
// target from client, whose Accept returns conn. For a udp flow that is a
// [*Session]. The target comes before the client, as in [netflow.Flow] and in
// the NewFlow of package capture.
func NewFlow(network string, target, client netip.AddrPort, conn net.Conn) *Flow {
	return &Flow{network: network, client: client, target: target, conn: conn}
}

// Network returns the network the flow was built with.
func (f *Flow) Network() string { return f.network }

// Target returns the target the flow was built with.
func (f *Flow) Target() netip.AddrPort { return f.target }

// Client returns the client the flow was built with.
func (f *Flow) Client() netip.AddrPort { return f.client }

// Accept returns the conn of the flow the first time. A second call, or one
// after Reject, returns an error.
func (f *Flow) Accept() (net.Conn, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.accepted {
		return nil, errors.New("flowtest: flow accepted twice")
	}
	if f.rejected {
		return nil, errors.New("flowtest: flow accepted after Reject")
	}
	f.accepted = true
	return f.conn, nil
}

// Reject records that the flow was refused. After Accept it does nothing.
func (f *Flow) Reject() {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.accepted {
		f.rejected = true
	}
}

// Accepted reports whether Accept returned the conn.
func (f *Flow) Accepted() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.accepted
}

// Rejected reports whether Reject was called before any Accept.
func (f *Flow) Rejected() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.rejected
}
