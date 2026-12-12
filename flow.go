// Package netflow provides what the flows of a traffic capture are served with.
//
// A capture takes the traffic of a machine, whether a packet filter redirects
// it, as package tproxy does, or a TUN device carries it, as package tun does,
// and hands each TCP connection, UDP session and ICMP echo session it takes to
// a [Handler] as a [Flow]. A handler answers a flow by accepting it, which
// gives it the connection of the flow, or by rejecting it:
//
//	func echo(ctx context.Context, f netflow.Flow) {
//		conn, err := f.Accept()
//		if err != nil {
//			return
//		}
//		defer conn.Close()
//		io.Copy(conn, conn)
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
	"net"
	"net/netip"
)

// A Flow is a TCP connection, UDP session or ICMP echo session taken by a
// capture and not yet answered.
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

	// Accept answers the flow and returns its connection, which depends on
	// the network:
	//
	//   - For tcp, Accept completes the handshake, and the conn carries the
	//     bytes of the connection.
	//   - For udp, the conn is also a [net.PacketConn]. Its ReadFrom
	//     returns each datagram, the first one already queued, with the
	//     target the client sent it to, and its WriteTo sends a datagram to
	//     the client from any address. Read and Write are its view
	//     connected to Target.
	//   - For icmp, Read returns each echo request, the first one already
	//     queued, as the ICMP message from its type byte on, and Write
	//     sends such a message, an echo reply, to the client from Target,
	//     with the identifier of the session and a fresh checksum in place
	//     of its own.
	//
	// Accept may be called once; a second call, or one after Reject,
	// returns an error.
	Accept() (net.Conn, error)

	// Reject refuses the flow: tcp resets the client, udp drops the
	// datagrams of the session without an ICMP error, and icmp leaves its
	// echo requests unanswered. After Accept it does nothing.
	Reject()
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
