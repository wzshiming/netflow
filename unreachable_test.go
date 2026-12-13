package netflow_test

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"testing"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/flowtest"
)

func newTestFlow(network string) *flowtest.Flow {
	return flowtest.NewFlow(network, netip.MustParseAddrPort("192.0.2.1:443"), netip.MustParseAddrPort("10.0.0.2:40000"), nil)
}

func TestDropHandlerAndUnreachableHandler(t *testing.T) {
	f := newTestFlow("tcp")
	netflow.DropHandler().ServeFlow(context.Background(), f)
	if !f.Dropped() {
		t.Fatal("DropHandler did not drop the flow")
	}
	f = newTestFlow("udp")
	netflow.UnreachableHandler(netflow.AdminProhibited).ServeFlow(context.Background(), f)
	if code, ok := f.UnreachableCode(); !ok || code != netflow.AdminProhibited {
		t.Fatalf("UnreachableHandler refused with %v, %v; want prohibited, true", code, ok)
	}
}

func TestARefusedFlowIsNotAccepted(t *testing.T) {
	conn, peer := net.Pipe()
	defer conn.Close()
	defer peer.Close()
	f := flowtest.NewFlow("tcp", netip.MustParseAddrPort("192.0.2.1:443"), netip.MustParseAddrPort("10.0.0.2:40000"), conn)
	f.Drop()
	f.Unreachable(netflow.PortUnreachable)
	f.Reject()
	if _, err := f.Accept(); err == nil {
		t.Fatal("Accept after Drop succeeded")
	}
	if _, ok := f.UnreachableCode(); ok || !f.Dropped() {
		t.Fatal("a refusal after Drop was recorded")
	}
}

func TestUnreachableCodes(t *testing.T) {
	for _, tt := range []struct {
		code   netflow.UnreachableCode
		name   string
		v4, v6 uint8
	}{
		{netflow.NetUnreachable, "net", 0, 0},
		{netflow.HostUnreachable, "host", 1, 3},
		{netflow.PortUnreachable, "port", 3, 4},
		{netflow.AdminProhibited, "prohibited", 13, 1},
	} {
		v4, ok4 := tt.code.ICMPv4()
		v6, ok6 := tt.code.ICMPv6()
		if tt.code.String() != tt.name || v4 != tt.v4 || !ok4 || v6 != tt.v6 || !ok6 {
			t.Errorf("%d: %q, ICMPv4 %d %v, ICMPv6 %d %v; want %q, %d, %d", tt.code, tt.code, v4, ok4, v6, ok6, tt.name, tt.v4, tt.v6)
		}
	}
	for _, code := range []netflow.UnreachableCode{0, netflow.AdminProhibited + 1} {
		if _, ok := code.ICMPv4(); ok {
			t.Errorf("%d.ICMPv4 ok", code)
		}
		if _, ok := code.ICMPv6(); ok {
			t.Errorf("%d.ICMPv6 ok", code)
		}
		if want := fmt.Sprintf("UnreachableCode(%d)", code); code.String() != want {
			t.Errorf("String() = %q, want %q", code.String(), want)
		}
	}
}
