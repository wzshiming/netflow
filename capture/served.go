package capture

import (
	"net"
	"net/netip"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/internal/flowconn"
)

var (
	_ netflow.TCPFlow  = tcpFlow{}
	_ netflow.UDPFlow  = udpFlow{}
	_ netflow.ICMPFlow = icmpFlow{}
)

// Served returns f as a handler is served it, the only way a handler answers
// f: for network "tcp", "udp" or "icmp" a [netflow.TCPFlow],
// [netflow.UDPFlow] or [netflow.ICMPFlow], whose accept of its network hands
// out the conn of f with the methods of its network, see [NewFlow], and for
// another network a flow that can only be rejected.
func (f *Flow) Served() netflow.Flow {
	v := served{f}
	switch f.network {
	case "tcp":
		return tcpFlow{v}
	case "udp":
		return udpFlow{v}
	case "icmp":
		return icmpFlow{v}
	}
	return v
}

// Accepted returns the flow a handler serves f on once it accepted f, with
// conn: as package sniff serves what it sniffed and handler/tls the TLS
// connection. It is the flow of the network of f, of its target and client,
// whose accept hands out conn and whose refusals call reject, f being
// accepted already.
func Accepted(f netflow.Flow, conn net.Conn, reject func()) netflow.Flow {
	return NewFlow(f.Network(), f.Target(), f.Client(), func() (net.Conn, error) { return conn, nil }, Refuse{Reject: reject}).Served()
}

// served is a Flow as a handler is served it.
type served struct{ f *Flow }

func (v served) Network() string                { return v.f.Network() }
func (v served) Target() netip.AddrPort         { return v.f.Target() }
func (v served) Client() netip.AddrPort         { return v.f.Client() }
func (v served) Reject()                        { v.f.reject() }
func (v served) RejectICMP(e netflow.ICMPError) { v.f.rejectICMP(e) }

// Accept accepts the flow with the conn as the accept of NewFlow returned it,
// which [netflow.Accept] returns: a *tls.Conn stays one, for net/http to tell
// that a request came over TLS.
func (v served) Accept() (net.Conn, error) { return v.f.accept() }

type tcpFlow struct{ served }

func (v tcpFlow) Drop() { v.f.drop() }

func (v tcpFlow) AcceptTCP() (netflow.TCPConn, error) {
	conn, err := v.f.accept()
	if err != nil {
		return nil, err
	}
	return flowconn.TCP(conn), nil
}

type udpFlow struct{ served }

func (v udpFlow) AcceptUDP() (netflow.UDPConn, error) {
	conn, err := v.f.accept()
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

type icmpFlow struct{ served }

func (v icmpFlow) AcceptICMP() (netflow.ICMPConn, error) {
	conn, err := v.f.accept()
	if err != nil {
		return nil, err
	}
	return flowconn.ICMP(conn), nil
}
