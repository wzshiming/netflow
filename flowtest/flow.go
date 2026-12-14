// Package flowtest provides utilities for testing flow handlers: doubles of
// what a netflow.Handler is served, a [Flow] and, as the conn of a UDP session,
// a [Session].
package flowtest

import (
	"errors"
	"net"
	"net/netip"
	"sync"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/internal/flowconn"
)

// A Flow is a double of netflow.Flow whose Accept returns the conn it was built
// with. It records how it was refused.
//
// It is the [netflow.TCPFlow], [netflow.UDPFlow] or [netflow.ICMPFlow] of its
// network, whose accept returns the conn with the methods of that network,
// those it lacks doing what they can, as those of a capture do. Drop and
// RejectICMP record how it was refused whatever its network.
type Flow interface {
	netflow.Flow
	// Accept returns the conn of the flow the first time. A second call, or
	// one after the flow was refused, returns an error.
	Accept() (net.Conn, error)
	// Drop records that the flow was refused and dropped. After Accept, or
	// once the flow was refused, it does nothing.
	Drop()
	// RejectICMP records that the flow was refused with the ICMP error e.
	// After Accept, or once the flow was refused, it does nothing.
	RejectICMP(e netflow.ICMPError)
	// Accepted reports whether Accept returned the conn.
	Accepted() bool
	// Rejected reports whether the flow was refused before any Accept, by
	// Reject, Drop or RejectICMP.
	Rejected() bool
	// Dropped reports whether the flow was refused by Drop.
	Dropped() bool
	// ICMPError returns the error the flow was refused with by RejectICMP;
	// ok is false if it was not.
	ICMPError() (e netflow.ICMPError, ok bool)
}

// flow is a Flow of any network, which tcpFlow, udpFlow and icmpFlow give the
// accept of theirs.
type flow struct {
	network        string
	client, target netip.AddrPort
	conn           net.Conn

	mu       sync.Mutex
	accepted bool
	rejected bool
	dropped  bool
	// icmpError is the error of RejectICMP, the zero one if not.
	icmpError netflow.ICMPError
}

var (
	_ netflow.TCPFlow  = tcpFlow{}
	_ netflow.UDPFlow  = udpFlow{}
	_ netflow.ICMPFlow = icmpFlow{}
)

// NewFlow returns a new flow of network to target from client, whose Accept
// returns conn: for "tcp", "udp" and "icmp" the flow of that network, for a udp
// flow conn being a [*Session]. The target comes before the client, as in
// [netflow.Flow] and in the NewFlow of package capture.
func NewFlow(network string, target, client netip.AddrPort, conn net.Conn) Flow {
	f := &flow{network: network, client: client, target: target, conn: conn}
	switch network {
	case "tcp":
		return tcpFlow{f}
	case "udp":
		return udpFlow{f}
	case "icmp":
		return icmpFlow{f}
	}
	return f
}

// Network returns the network the flow was built with.
func (f *flow) Network() string { return f.network }

// Target returns the target the flow was built with.
func (f *flow) Target() netip.AddrPort { return f.target }

// Client returns the client the flow was built with.
func (f *flow) Client() netip.AddrPort { return f.client }

// Accept returns the conn of the flow the first time. A second call, or one
// after the flow was refused, returns an error.
func (f *flow) Accept() (net.Conn, error) {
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

type tcpFlow struct{ *flow }

// AcceptTCP returns the conn as Accept does, as a [netflow.TCPConn].
func (f tcpFlow) AcceptTCP() (netflow.TCPConn, error) {
	conn, err := f.Accept()
	if err != nil {
		return nil, err
	}
	return flowconn.TCP(conn), nil
}

type udpFlow struct{ *flow }

// AcceptUDP returns the conn as Accept does, as a [netflow.UDPConn]: that of
// a [*Session] is the session. It closes a conn that is no [net.PacketConn]
// and fails, as a capture does.
func (f udpFlow) AcceptUDP() (netflow.UDPConn, error) {
	conn, err := f.Accept()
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

type icmpFlow struct{ *flow }

// AcceptICMP returns the conn as Accept does, as a [netflow.ICMPConn].
func (f icmpFlow) AcceptICMP() (netflow.ICMPConn, error) {
	conn, err := f.Accept()
	if err != nil {
		return nil, err
	}
	return flowconn.ICMP(conn), nil
}

// Reject records that the flow was refused. After Accept, or once the flow
// was refused, it does nothing.
func (f *flow) Reject() { f.refuse(func() {}) }

// Drop records that the flow was refused and dropped. After Accept, or once
// the flow was refused, it does nothing.
func (f *flow) Drop() { f.refuse(func() { f.dropped = true }) }

// RejectICMP records that the flow was refused with the ICMP error e. After
// Accept, or once the flow was refused, it does nothing.
func (f *flow) RejectICMP(e netflow.ICMPError) {
	f.refuse(func() { f.icmpError = e })
}

// refuse records that the flow was refused, and how, with f.mu held, unless
// it was answered already.
func (f *flow) refuse(how func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.accepted && !f.rejected {
		f.rejected = true
		how()
	}
}

// Accepted reports whether Accept returned the conn.
func (f *flow) Accepted() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.accepted
}

// Rejected reports whether the flow was refused before any Accept, by
// Reject, Drop or RejectICMP.
func (f *flow) Rejected() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.rejected
}

// Dropped reports whether the flow was refused by Drop.
func (f *flow) Dropped() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.dropped
}

// ICMPError returns the error the flow was refused with by RejectICMP; ok is
// false if it was not.
func (f *flow) ICMPError() (e netflow.ICMPError, ok bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.icmpError, f.icmpError != netflow.ICMPError{}
}
