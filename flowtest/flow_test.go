package flowtest_test

import (
	"errors"
	"net"
	"net/netip"
	"testing"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/flowtest"
)

var _ netflow.Flow = (*flowtest.Flow)(nil)

var (
	testClient = netip.MustParseAddrPort("10.0.0.2:40000")
	testTarget = netip.MustParseAddrPort("10.0.0.53:53")
	testOther  = netip.MustParseAddrPort("10.0.0.54:53")
)

func testPipeFlow(t *testing.T) (*flowtest.Flow, net.Conn) {
	t.Helper()
	a, b := net.Pipe()
	t.Cleanup(func() {
		a.Close()
		b.Close()
	})
	return flowtest.NewFlow("tcp", testTarget, testClient, a), a
}

func TestFlowReportsWhatItWasBuiltWith(t *testing.T) {
	f := flowtest.NewFlow("udp", testTarget, testClient, nil)
	if f.Network() != "udp" || f.Client() != testClient || f.Target() != testTarget {
		t.Fatalf("Network, Client, Target = %q, %v, %v; want udp, %v, %v", f.Network(), f.Client(), f.Target(), testClient, testTarget)
	}
}

func TestFlowAcceptReturnsItsConn(t *testing.T) {
	f, conn := testPipeFlow(t)
	got, err := f.Accept()
	if err != nil || got != conn {
		t.Fatalf("Accept() = %v, %v; want the conn it was built with", got, err)
	}
	if !f.Accepted() || f.Rejected() {
		t.Fatalf("after Accept: Accepted %v, Rejected %v; want true, false", f.Accepted(), f.Rejected())
	}
}

func TestFlowSecondAcceptFails(t *testing.T) {
	f, _ := testPipeFlow(t)
	f.Accept()
	if got, err := f.Accept(); err == nil {
		t.Fatalf("second Accept() = %v, nil; want an error", got)
	}
}

func TestFlowAcceptAfterRejectFails(t *testing.T) {
	f, _ := testPipeFlow(t)
	f.Reject()
	if got, err := f.Accept(); err == nil {
		t.Fatalf("Accept() after Reject = %v, nil; want an error", got)
	}
	if f.Accepted() {
		t.Fatal("Accepted() = true after an Accept refused for Reject")
	}
}

func TestFlowRecordsReject(t *testing.T) {
	f, _ := testPipeFlow(t)
	if f.Rejected() {
		t.Fatal("Rejected() = true before Reject")
	}
	f.Reject()
	if !f.Rejected() || f.Accepted() {
		t.Fatalf("after Reject: Rejected %v, Accepted %v; want true, false", f.Rejected(), f.Accepted())
	}
}

func TestFlowRejectAfterAcceptDoesNothing(t *testing.T) {
	f, _ := testPipeFlow(t)
	f.Accept()
	f.Reject()
	if f.Rejected() {
		t.Fatal("Rejected() = true for a Reject after Accept, which the Flow contract makes a no-op")
	}
}

func TestFlowRecordsHowItWasRefused(t *testing.T) {
	f, _ := testPipeFlow(t)
	f.Drop()
	if !f.Dropped() || !f.Rejected() {
		t.Fatalf("after Drop: Dropped %v, Rejected %v; want true, true", f.Dropped(), f.Rejected())
	}
	if _, ok := f.ICMPError(); ok {
		t.Fatal("ICMPError() ok after Drop")
	}

	f, _ = testPipeFlow(t)
	f.RejectICMP(netflow.PacketTooBig(1400))
	f.Drop()
	if e, ok := f.ICMPError(); !ok || e != netflow.PacketTooBig(1400) || f.Dropped() {
		t.Fatalf("after RejectICMP and Drop: ICMPError %v, %v, Dropped %v; want packet too big (mtu 1400), true, false", e, ok, f.Dropped())
	}
	if got, err := f.Accept(); err == nil {
		t.Fatalf("Accept() after RejectICMP = %v, nil; want an error", got)
	}
}

func TestFlowNotRefusedAfterAccept(t *testing.T) {
	f, _ := testPipeFlow(t)
	f.Accept()
	f.Drop()
	f.RejectICMP(netflow.Unreachable(netflow.HostUnreachable))
	if _, ok := f.ICMPError(); ok || f.Dropped() || f.Rejected() {
		t.Fatal("a flow accepted was recorded as refused")
	}
}

func TestFlowAcceptOfAnotherNetworkFailsWithoutAnswering(t *testing.T) {
	f := flowtest.NewFlow("udp", testTarget, testClient, flowtest.NewSession(testClient, testTarget))
	if _, err := f.AcceptTCP(); err == nil {
		t.Fatal("AcceptTCP of a udp flow succeeded")
	}
	if _, err := f.AcceptICMP(); err == nil {
		t.Fatal("AcceptICMP of a udp flow succeeded")
	}
	if f.Accepted() || f.Rejected() {
		t.Fatal("an accept of another network answered the flow")
	}
	if _, err := f.AcceptUDP(); err != nil {
		t.Fatalf("AcceptUDP: %v", err)
	}
}

func TestFlowAcceptTCPGivesTheConnTheMethodsItLacks(t *testing.T) {
	f, _ := testPipeFlow(t)
	tc, err := f.AcceptTCP()
	if err != nil {
		t.Fatalf("AcceptTCP: %v", err)
	}
	if err := tc.Reset(); err != nil {
		t.Fatalf("Reset: %v", err)
	}
	if _, err := tc.Write([]byte("x")); err == nil {
		t.Fatal("Reset left the conn open")
	}
}

func TestSessionRecordsTheICMPErrorsItSends(t *testing.T) {
	s := flowtest.NewSession(testClient, testTarget)
	mapped := netip.AddrPortFrom(netip.AddrFrom16(testOther.Addr().As16()), testOther.Port())
	if err := s.WriteICMPTo(netflow.Unreachable(netflow.PortUnreachable), mapped); err != nil {
		t.Fatalf("WriteICMPTo: %v", err)
	}
	for _, e := range []netflow.ICMPError{{}, netflow.Unreachable(0), netflow.PacketTooBig(1 << 16)} {
		if err := s.WriteICMPTo(e, testTarget); err == nil {
			t.Errorf("WriteICMPTo of %v, which ICMP cannot tell, succeeded", e)
		}
	}
	s.Close()
	if err := s.WriteICMPTo(netflow.Unreachable(netflow.HostUnreachable), testTarget); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("WriteICMPTo once closed = %v, want net.ErrClosed", err)
	}
	if got := s.ICMPErrors(); len(got) != 1 || got[0] != (flowtest.SentICMP{Target: testOther, Err: netflow.Unreachable(netflow.PortUnreachable)}) {
		t.Fatalf("ICMPErrors() = %v, want [{%v unreachable (port)}]", got, testOther)
	}
}
