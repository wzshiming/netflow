package netflow_test

import (
	"net"
	"net/netip"
	"testing"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/flowtest"
)

// minimalFlow is a Flow with nothing beyond the methods every flow has.
type minimalFlow struct{ network string }

func (f minimalFlow) Network() string      { return f.network }
func (minimalFlow) Target() netip.AddrPort { return netip.MustParseAddrPort("192.0.2.1:443") }
func (minimalFlow) Client() netip.AddrPort { return netip.MustParseAddrPort("10.0.0.2:40000") }
func (minimalFlow) Reject()                {}

func TestAcceptFailsForAFlowThatIsNotTheFlowOfItsNetwork(t *testing.T) {
	for _, network := range []string{"tcp", "udp", "icmp", "sctp"} {
		if conn, err := netflow.Accept(minimalFlow{network}); err == nil || conn != nil {
			t.Errorf("Accept of a bare %s flow = %v, %v; want an error", network, conn, err)
		}
	}
	f := flowtest.NewFlow("sctp", netip.MustParseAddrPort("192.0.2.1:443"), netip.MustParseAddrPort("10.0.0.2:40000"), nil)
	if _, err := netflow.Accept(f); err == nil || f.Accepted() || f.Rejected() {
		t.Errorf("Accept of an sctp flow: %v, accepted %v, rejected %v; want an error and the flow unanswered", err, f.Accepted(), f.Rejected())
	}
}

func TestAcceptReturnsTheConnAsTheFlowMadeIt(t *testing.T) {
	conn, peer := net.Pipe()
	defer peer.Close()
	f := flowtest.NewFlow("tcp", netip.MustParseAddrPort("192.0.2.1:443"), netip.MustParseAddrPort("10.0.0.2:40000"), conn)
	got, err := netflow.Accept(f)
	if err != nil || got != conn {
		t.Fatalf("Accept = %v, %v; want the conn of the flow, unwrapped", got, err)
	}
	if !f.Accepted() {
		t.Fatal("the flow was not accepted")
	}
}
