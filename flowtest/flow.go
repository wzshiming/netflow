// Package flowtest provides utilities for testing flow handlers: doubles of
// what a netflow.Handler is served, a [Flow] and, as the conn of a UDP session,
// a [Session].
package flowtest

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/internal/flowconn"
)

// A Flow is a double of netflow.Flow whose Accept returns the conn it was built
// with. It records how it was refused.
//
// It is a [netflow.TCPFlow], [netflow.UDPFlow] and [netflow.ICMPFlow] whatever
// its network, as a handler tells the network of a flow by its Network. The
// accept of its network returns the conn with the methods of that network,
// those it lacks doing what they can, as those of a capture do; the accept of
// another network fails without answering the flow.
type Flow struct {
	network        string
	client, target netip.AddrPort
	conn           net.Conn

	mu       sync.Mutex
	accepted bool
	rejected bool
	dropped  bool
	// unreachable is the code of Unreachable, if refusedUnreachable.
	unreachable        netflow.UnreachableCode
	refusedUnreachable bool
}

var (
	_ netflow.TCPFlow  = (*Flow)(nil)
	_ netflow.UDPFlow  = (*Flow)(nil)
	_ netflow.ICMPFlow = (*Flow)(nil)
)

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
// after the flow was refused, returns an error.
func (f *Flow) Accept() (net.Conn, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.accepted {
		return nil, errors.New("flowtest: flow accepted twice")
	}
	if f.rejected {
		return nil, errors.New("flowtest: flow accepted after it was refused")
	}
	f.accepted = true
	return f.conn, nil
}

// AcceptTCP returns the conn of a tcp flow as Accept does, as a
// [netflow.TCPConn].
func (f *Flow) AcceptTCP() (netflow.TCPConn, error) {
	conn, err := f.acceptAs("tcp")
	if err != nil {
		return nil, err
	}
	return flowconn.TCP(conn), nil
}

// AcceptUDP returns the conn of a udp flow as Accept does, as a
// [netflow.UDPConn]: that of a [*Session] is the session. It closes a conn
// that is no [net.PacketConn] and fails, as a capture does.
func (f *Flow) AcceptUDP() (netflow.UDPConn, error) {
	conn, err := f.acceptAs("udp")
	if err != nil {
		return nil, err
	}
	u, err := flowconn.UDP(conn)
	if err != nil {
		conn.Close()
		return nil, err
	}
	return u, nil
}

// AcceptICMP returns the conn of an icmp flow as Accept does, as a
// [netflow.ICMPConn].
func (f *Flow) AcceptICMP() (netflow.ICMPConn, error) {
	conn, err := f.acceptAs("icmp")
	if err != nil {
		return nil, err
	}
	return flowconn.ICMP(conn), nil
}

// acceptAs accepts the flow if its network is network.
func (f *Flow) acceptAs(network string) (net.Conn, error) {
	if f.network != network {
		return nil, fmt.Errorf("flowtest: accept %s of a %s flow", network, f.network)
	}
	return f.Accept()
}

// Reject records that the flow was refused. After Accept, or once the flow
// was refused, it does nothing.
func (f *Flow) Reject() { f.refuse(func() {}) }

// Drop records that the flow was refused and dropped. After Accept, or once
// the flow was refused, it does nothing.
func (f *Flow) Drop() { f.refuse(func() { f.dropped = true }) }

// Unreachable records that the flow was refused with an ICMP error of code.
// After Accept, or once the flow was refused, it does nothing.
func (f *Flow) Unreachable(code netflow.UnreachableCode) {
	f.refuse(func() { f.unreachable, f.refusedUnreachable = code, true })
}

// refuse records that the flow was refused, and how, with f.mu held, unless
// it was answered already.
func (f *Flow) refuse(how func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.accepted && !f.rejected {
		f.rejected = true
		how()
	}
}

// Accepted reports whether Accept returned the conn.
func (f *Flow) Accepted() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.accepted
}

// Rejected reports whether the flow was refused before any Accept, by
// Reject, Drop or Unreachable.
func (f *Flow) Rejected() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.rejected
}

// Dropped reports whether the flow was refused by Drop.
func (f *Flow) Dropped() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.dropped
}

// UnreachableCode returns the code the flow was refused with by Unreachable;
// ok is false if it was not.
func (f *Flow) UnreachableCode() (code netflow.UnreachableCode, ok bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.unreachable, f.refusedUnreachable
}
