package flowconn

import (
	"errors"
	"net"
	"net/netip"
	"testing"

	"github.com/wzshiming/netflow"
)

var (
	testTarget = netip.MustParseAddrPort("192.0.2.1:443")
	testClient = netip.MustParseAddrPort("198.51.100.7:50000")
)

// outerFlow is the flow a handler accepted, of which Accepted takes the network, target and client.
type outerFlow struct{ network string }

func (f outerFlow) Network() string        { return f.network }
func (f outerFlow) Target() netip.AddrPort { return testTarget }
func (f outerFlow) Client() netip.AddrPort { return testClient }
func (f outerFlow) Reject()                { panic("Reject of the outer flow") }

// packetPipe is a conn of a UDP session, without the WriteICMPTo of a netflow.UDPConn.
type packetPipe struct{ net.Conn }

func (packetPipe) ReadFrom([]byte) (int, net.Addr, error) { return 0, nil, errors.ErrUnsupported }
func (packetPipe) WriteTo([]byte, net.Addr) (int, error)  { return 0, errors.ErrUnsupported }

func TestAccepted(t *testing.T) {
	conn, peer := net.Pipe()
	defer conn.Close()
	defer peer.Close()
	rejects := 0
	f := Accepted(outerFlow{"tcp"}, conn, func() { rejects++ })
	if f.Network() != "tcp" || f.Target() != testTarget || f.Client() != testClient {
		t.Fatalf("flow = %s %s -> %s, want tcp %s -> %s", f.Network(), f.Client(), f.Target(), testClient, testTarget)
	}
	got, err := netflow.Accept(f)
	if err != nil || got != conn {
		t.Fatalf("Accept = %v, %v; want the conn as it is", got, err)
	}
	if _, err := netflow.Accept(f); !errors.Is(err, ErrAccepted) {
		t.Fatalf("second Accept = %v, want ErrAccepted", err)
	}
	f.Reject()
	if rejects != 0 {
		t.Fatal("Reject after Accept called reject")
	}
}

func TestAcceptedRefusals(t *testing.T) {
	for _, tt := range []struct {
		name   string
		refuse func(netflow.Flow)
	}{
		{"Reject", netflow.Flow.Reject},
		{"Drop", func(f netflow.Flow) { f.(netflow.TCPFlow).Drop() }},
		{"RejectICMP", func(f netflow.Flow) { netflow.RejectICMP(f, netflow.Unreachable(netflow.PortUnreachable)) }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			rejects := 0
			f := Accepted(outerFlow{"tcp"}, nil, func() { rejects++ })
			tt.refuse(f)
			tt.refuse(f)
			f.Reject()
			if rejects != 1 {
				t.Fatalf("reject called %d times, want once", rejects)
			}
			if _, err := f.(netflow.TCPFlow).AcceptTCP(); !errors.Is(err, ErrRejected) {
				t.Fatalf("AcceptTCP after %s = %v, want ErrRejected", tt.name, err)
			}
		})
	}
}

func TestAcceptedNetworks(t *testing.T) {
	conn, peer := net.Pipe()
	defer conn.Close()
	defer peer.Close()

	udp, ok := netflow.AsUDP(Accepted(outerFlow{"udp"}, packetPipe{conn}, func() {}))
	if !ok {
		t.Fatal("Accepted of a udp flow is no UDPFlow")
	}
	uc, err := udp.AcceptUDP()
	if err != nil {
		t.Fatalf("AcceptUDP = %v", err)
	}
	if err := uc.WriteICMPTo(netflow.Unreachable(netflow.PortUnreachable), testTarget); !errors.Is(err, errors.ErrUnsupported) {
		t.Fatalf("WriteICMPTo of a conn without one = %v, want errors.ErrUnsupported", err)
	}

	icmp, ok := netflow.AsICMP(Accepted(outerFlow{"icmp"}, conn, func() {}))
	if !ok {
		t.Fatal("Accepted of an icmp flow is no ICMPFlow")
	}
	if _, err := icmp.AcceptICMP(); err != nil {
		t.Fatalf("AcceptICMP = %v", err)
	}

	other := Accepted(outerFlow{"sctp"}, conn, func() {})
	if _, ok := netflow.AsTCP(other); ok {
		t.Fatal("Accepted of an sctp flow is a TCPFlow")
	}
	if got, err := netflow.Accept(other); err == nil {
		t.Fatalf("Accept of an sctp flow = %v, want an error", got)
	}
}
