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

// Served returns f as a handler is served it, a [netflow.Flow] that answers as
// f does: for network "tcp", "udp" or "icmp" a [netflow.TCPFlow],
// [netflow.UDPFlow] or [netflow.ICMPFlow], whose accept of its network hands
// out the conn of f with the methods of its network, see [NewFlow], and for
// another network a flow that can only be rejected.
func (f *Flow) Served() netflow.Flow {
	v := served{f}
	switch f.network {
	case "tcp":
		return tcpFlow{refusable{v}}
	case "udp":
		return udpFlow{refusable{v}}
	case "icmp":
		return icmpFlow{refusable{v}}
	}
	return v
}

// served is a Flow as a handler is served it, with the methods of a netflow.Flow alone.
type served struct{ f *Flow }

func (v served) Network() string        { return v.f.Network() }
func (v served) Target() netip.AddrPort { return v.f.Target() }
func (v served) Client() netip.AddrPort { return v.f.Client() }
func (v served) Reject()                { v.f.Reject() }

// refusable is a served flow that can also be refused with an ICMP error.
type refusable struct{ served }

func (v refusable) Unreachable(code netflow.UnreachableCode) { v.f.Unreachable(code) }

// Accept accepts the flow with the conn as the accept of NewFlow returned it,
// which [netflow.Accept] returns: a *tls.Conn stays one, for net/http to tell
// that a request came over TLS.
func (v refusable) Accept() (net.Conn, error) { return v.f.Accept() }

type tcpFlow struct{ refusable }

func (v tcpFlow) Drop() { v.f.Drop() }

func (v tcpFlow) AcceptTCP() (netflow.TCPConn, error) {
	conn, err := v.f.Accept()
	if err != nil {
		return nil, err
	}
	return flowconn.TCP(conn), nil
}

type udpFlow struct{ refusable }

func (v udpFlow) AcceptUDP() (netflow.UDPConn, error) {
	conn, err := v.f.Accept()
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

type icmpFlow struct{ refusable }

func (v icmpFlow) AcceptICMP() (netflow.ICMPConn, error) {
	conn, err := v.f.Accept()
	if err != nil {
		return nil, err
	}
	return flowconn.ICMP(conn), nil
}
