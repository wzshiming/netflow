// Package netflow provides what the flows of a traffic capture are served with.
//
// A capture takes the traffic of a machine, whether a packet filter redirects
// it, as package tproxy does, or a TUN device carries it, as package tun does,
// and hands each TCP connection, UDP session and ICMP echo session it takes to
// a [Handler] as a [Flow]. A handler answers a flow by accepting it, which
// gives it the connection of the flow, or by refusing it: [Flow.Reject] resets
// a TCP client, [TCPFlow.Drop] leaves it unanswered, and the Unreachable of a
// flow sends it an ICMP error:
//
//	func echo(ctx context.Context, f netflow.Flow) {
//		conn, err := netflow.Accept(f)
//		if err != nil {
//			return
//		}
//		defer conn.Close()
//		io.Copy(conn, conn)
//	}
//
// A flow of each network is a [TCPFlow], [UDPFlow] or [ICMPFlow], whose accept
// returns a conn with what only that network has: a [TCPConn] ends its
// connection with a half-close or a reset, and a [UDPConn] and an [ICMPConn]
// send their client the ICMP error a relay met on the way to the target:
//
//	func relay(ctx context.Context, f netflow.Flow) {
//		tf, ok := f.(netflow.TCPFlow)
//		if f.Network() != "tcp" || !ok {
//			f.Reject()
//			return
//		}
//		conn, err := tf.AcceptTCP()
//		if err != nil {
//			return
//		}
//		defer conn.Close()
//		if !serve(conn) {
//			conn.Reset()
//		}
//	}
//
// A [ServeMux] dispatches flows to handlers by network and destination, and a
// [Listener] is a handler that turns its flows into the conns of a
// [net.Listener], for a server of the standard library to accept:
//
//	mux := netflow.NewServeMux()
//	mux.Handle("tcp", "", &tcp.Handler{})
//	mux.Handle("udp", "", &udp.Handler{})
//	mux.HandleFunc("tcp", "10.0.0.1:7", echo)
//
//	l := netflow.NewListener()
//	mux.Handle("tcp", ":80", l)
//	go http.Serve(l, nil)
//
// A capture hands over the address a client dialled, not the name it looked
// up: a handler of package sniff finds the domain of a flow in its first
// bytes, the server name of a TLS or QUIC ClientHello or the Host of an HTTP
// request, and a [DomainMux] dispatches flows by it, as [Domain] returns it:
//
//	domains := netflow.NewDomainMux()
//	domains.Handle("example.com", direct)
//	domains.Handle("", proxied)
//	mux.Handle("tcp", "", domains)
//	h := &sniff.Handler{Handler: mux}
//
// The handlers that relay flows to their targets are in the packages
// handler/tcp, handler/udp and handler/icmp; that of handler/dns answers DNS
// queries, those of handler/http and handler/https serve flows with a handler
// of net/http, that of handler/tls answers the TLS handshakes of flows for
// another handler to serve, and that of handler/quic serves the QUIC
// connections of UDP sessions.
//
// Package flowlog logs flows, package tracker keeps the conns dialled for
// them, and package flowtest provides doubles of flows to test a handler with.
// Package capture provides what a capture builds the flows it takes with.
// Package relay assembles the handler a capture serves its flows with.
//
// The package depends on the standard library alone, so a handler needs no
// network stack to be written or tested.
package netflow

import (
	"context"
	"fmt"
	"net"
	"net/netip"
)

// A Flow is a TCP connection, UDP session or ICMP echo session taken by a
// capture and not yet answered. It has what every flow has: where it goes, and
// that it can be rejected. A flow of network "tcp", "udp" or "icmp" is also a
// [TCPFlow], [UDPFlow] or [ICMPFlow], which accepts it and refuses it in the
// other ways of that network; a handler tells the network of a flow by Network,
// then takes the flow as the one of that network. [Accept] accepts a flow of
// any of them, for a handler that needs no more than its net.Conn.
//
// A UDP session carries every datagram one client address and port sends, to
// any target, until its conn is closed or the flow rejected. An ICMP session
// carries the echo requests, IPv4 or IPv6, one client address sends to one
// target under one identifier, until its conn is closed or the flow rejected.
type Flow interface {
	// Network returns the network of the flow: "tcp", "udp" or "icmp".
	Network() string

	// Target returns the destination of the flow: for tcp the address the
	// client dialled, for udp the destination of the first datagram of the
	// session, and for icmp the address pinged, with port 0.
	Target() netip.AddrPort

	// Client returns the source of the flow. For icmp its port is the echo
	// identifier.
	Client() netip.AddrPort

	// Reject refuses the flow: tcp resets the client, udp drops the
	// datagrams of the session without an ICMP error, and icmp leaves its
	// echo requests unanswered. Every capture can reject a flow, and the
	// other refusals of a network reject one where its capture cannot do as
	// they ask. Once the flow is accepted or refused it does nothing.
	Reject()
}

// A TCPFlow is a [Flow] of network "tcp": every such flow is one.
//
// A flow may be accepted or refused once, in one of its ways: a second call,
// or one after another, does nothing, and an accept then returns an error.
type TCPFlow interface {
	Flow

	// AcceptTCP answers the flow: it completes the handshake and returns
	// the connection.
	AcceptTCP() (TCPConn, error)

	// Drop refuses the flow with no answer at all, as though the capture
	// never took it: the SYN of the client is left unanswered, without the
	// reset of Reject, so that the client times out. A capture that cannot
	// leave a flow unanswered rejects it instead.
	Drop()

	// Unreachable refuses the flow by sending its client a Destination
	// Unreachable error of code, as [UDPFlow.Unreachable] does. Some
	// clients abort a connection on the error at once and others retry
	// until they time out: Reject is what refuses one for sure.
	Unreachable(code UnreachableCode)
}

// A TCPConn is the conn of an accepted [TCPFlow]: it carries the bytes of the
// connection, and ends it either way TCP can.
type TCPConn interface {
	net.Conn

	// CloseWrite ends the bytes sent to the client, with a FIN, and leaves
	// those it sends to be read. A conn that cannot returns an error,
	// [errors.ErrUnsupported] for one that has no half-close at all.
	CloseWrite() error

	// Reset closes the conn by resetting the client, with an RST rather
	// than the FIN of Close, as when the target of the flow resets it or a
	// handler gives up on it: the client learns that the connection failed
	// instead of taking what it got for all. A capture that cannot reset a
	// connection closes it.
	//
	// A Read of the conn that fails because the client reset the
	// connection returns an error that is [syscall.ECONNRESET], or the
	// WSAECONNRESET a socket returns on Windows, for a relay to pass the
	// reset on.
	Reset() error
}

// A UDPFlow is a [Flow] of network "udp": every such flow is one. It is
// accepted or refused once, as a [TCPFlow] is.
type UDPFlow interface {
	Flow

	// AcceptUDP answers the flow, and returns the conn of the session.
	AcceptUDP() (UDPConn, error)

	// Unreachable refuses the flow by sending its client a Destination
	// Unreachable error of code, ICMP for an IPv4 flow and ICMPv6 for an
	// IPv6 one, that quotes the packet the flow began with. A capture that
	// cannot send it rejects the flow instead, as Unreachable does for a
	// code other than the constants of [UnreachableCode].
	Unreachable(code UnreachableCode)
}

// A UDPConn is the conn of an accepted [UDPFlow], the datagrams of its session.
//
// Its ReadFrom returns each datagram, the first one already queued, with the
// target the client sent it to, and its WriteTo sends a datagram to the client
// from any address, a [*net.UDPAddr]. Read and Write are its view connected to
// the Target of the flow.
type UDPConn interface {
	net.Conn
	net.PacketConn

	// Unreachable sends the client a Destination Unreachable error of code,
	// ICMP for an IPv4 session and ICMPv6 for an IPv6 one, as though a
	// datagram it sent to target met it on its way: for a relay to tell the
	// client what its target or the path to it told the relay. It returns
	// [errors.ErrUnsupported] where the capture cannot send one, and an
	// error for a code other than the constants of [UnreachableCode].
	Unreachable(target netip.AddrPort, code UnreachableCode) error
}

// An ICMPFlow is a [Flow] of network "icmp": every such flow is one. It is
// accepted or refused once, as a [TCPFlow] is.
type ICMPFlow interface {
	Flow

	// AcceptICMP answers the flow, and returns the conn of the echo
	// session.
	AcceptICMP() (ICMPConn, error)

	// Unreachable refuses the flow by sending its client a Destination
	// Unreachable error of code, as [UDPFlow.Unreachable] does.
	Unreachable(code UnreachableCode)
}

// Accept accepts f and returns its conn as a net.Conn: for a handler that
// needs no more of it, as one that serves it with net/http. A flow that has a
// method Accept() (net.Conn, error), as those package capture serves, is
// accepted with that, which returns the conn as it is made: the [*tls.Conn] of
// package handler/tls stays one, for net/http to tell a request came over TLS.
// Else it is accepted with the accept of its network, the AcceptTCP of a
// [TCPFlow], the AcceptUDP of a [UDPFlow] or the AcceptICMP of an [ICMPFlow].
// It fails, leaving f unanswered, for a flow of another network, or one that
// is not the flow of its network.
func Accept(f Flow) (net.Conn, error) {
	typed := false
	switch f.Network() {
	case "tcp":
		_, typed = f.(TCPFlow)
	case "udp":
		_, typed = f.(UDPFlow)
	case "icmp":
		_, typed = f.(ICMPFlow)
	}
	if !typed {
		return nil, fmt.Errorf("netflow: accept a %s flow, a %T: not the flow of its network", f.Network(), f)
	}
	if a, ok := f.(interface{ Accept() (net.Conn, error) }); ok {
		return a.Accept()
	}
	switch f.Network() {
	case "tcp":
		return asConn(f.(TCPFlow).AcceptTCP())
	case "udp":
		return asConn(f.(UDPFlow).AcceptUDP())
	default:
		return asConn(f.(ICMPFlow).AcceptICMP())
	}
}

// asConn returns conn as a net.Conn, or nil with err.
func asConn[C net.Conn](conn C, err error) (net.Conn, error) {
	if err != nil {
		return nil, err
	}
	return conn, nil
}

// unreachable returns how f, as the flow of its network, is refused with an ICMP error; ok is false for a flow of another network, or one that is not the flow of its network.
func unreachable(f Flow) (refuse func(UnreachableCode), ok bool) {
	switch f.Network() {
	case "tcp":
		if tf, ok := f.(TCPFlow); ok {
			return tf.Unreachable, true
		}
	case "udp":
		if uf, ok := f.(UDPFlow); ok {
			return uf.Unreachable, true
		}
	case "icmp":
		if icmpFlow, ok := f.(ICMPFlow); ok {
			return icmpFlow.Unreachable, true
		}
	}
	return nil, false
}

// An ICMPConn is the conn of an accepted [ICMPFlow], the echo requests of its
// session.
//
// Read returns each echo request, the first one already queued, as the ICMP
// message from its type byte on, and Write sends such a message, an echo
// reply, to the client from the Target of the flow, with the identifier of the
// session and a fresh checksum in place of its own.
type ICMPConn interface {
	net.Conn

	// Unreachable sends the client a Destination Unreachable error of code
	// about its echo requests, ICMP for an IPv4 session and ICMPv6 for an
	// IPv6 one, as though one met it on its way to the Target of the flow.
	// It returns [errors.ErrUnsupported] where the capture cannot send one,
	// and an error for a code other than the constants of
	// [UnreachableCode].
	Unreachable(code UnreachableCode) error
}

// A Handler serves the flows a capture takes.
//
// ServeFlow is called once per flow, on its own goroutine, with a ctx that ends
// with the capture and, for a tcp flow, also once the capture rejects it as
// left unanswered for too long. The flow is over once ServeFlow returns: a flow
// neither accepted nor rejected is rejected, and an accepted conn still open is
// closed.
type Handler interface {
	ServeFlow(ctx context.Context, f Flow)
}

// The HandlerFunc type is an adapter to allow the use of ordinary functions as
// flow handlers. If f is a function with the appropriate signature,
// HandlerFunc(f) is a [Handler] that calls f.
type HandlerFunc func(context.Context, Flow)

// ServeFlow calls h(ctx, f).
func (h HandlerFunc) ServeFlow(ctx context.Context, f Flow) { h(ctx, f) }

// RejectHandler returns a handler that rejects every flow, as [Flow.Reject]
// does: a TCP connection is reset, and the datagrams of a UDP session and the
// echo requests of an ICMP session are dropped unanswered.
//
// Registered on a [ServeMux], it refuses the flows of its pattern which a wider
// pattern would serve. This one leaves a client without QUIC, to fall back to
// TCP:
//
//	mux.Handle("udp", ":443", netflow.RejectHandler())
func RejectHandler() Handler {
	return HandlerFunc(func(_ context.Context, f Flow) { f.Reject() })
}

// DropHandler returns a handler that drops every flow: a TCP flow as
// [TCPFlow.Drop] does, its client left to time out, as though nothing were on
// the path, rather than reset, and another flow as Reject does, which leaves
// it unanswered already.
func DropHandler() Handler {
	return HandlerFunc(func(_ context.Context, f Flow) {
		if tf, ok := f.(TCPFlow); ok && f.Network() == "tcp" {
			tf.Drop()
			return
		}
		f.Reject()
	})
}

// UnreachableHandler returns a handler that refuses every flow with an ICMP
// error of code, as the Unreachable of [TCPFlow], [UDPFlow] and [ICMPFlow]
// does, and rejects a flow of another network. This one tells a client at once
// that QUIC is not there, where a dropped session leaves it to wait before it
// falls back to TCP:
//
//	mux.Handle("udp", ":443", netflow.UnreachableHandler(netflow.PortUnreachable))
func UnreachableHandler(code UnreachableCode) Handler {
	return HandlerFunc(func(_ context.Context, f Flow) {
		if refuse, ok := unreachable(f); ok {
			refuse(code)
			return
		}
		f.Reject()
	})
}
