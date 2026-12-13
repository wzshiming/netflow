package netflow_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"syscall"
	"testing"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/flowtest"
)

func newTestFlow(network string) *flowtest.Flow {
	return flowtest.NewFlow(network, netip.MustParseAddrPort("192.0.2.1:443"), netip.MustParseAddrPort("10.0.0.2:40000"), nil)
}

func TestDropHandlerAndRejectICMPHandler(t *testing.T) {
	f := newTestFlow("tcp")
	netflow.DropHandler().ServeFlow(context.Background(), f)
	if !f.Dropped() {
		t.Fatal("DropHandler did not drop the flow")
	}
	f = newTestFlow("udp")
	netflow.DropHandler().ServeFlow(context.Background(), f)
	if f.Dropped() || !f.Rejected() {
		t.Fatal("DropHandler did not reject a udp flow, which has no Drop")
	}
	f = newTestFlow("udp")
	netflow.RejectICMPHandler(netflow.Unreachable(netflow.AdminProhibited)).ServeFlow(context.Background(), f)
	if e, ok := f.ICMPError(); !ok || e != netflow.Unreachable(netflow.AdminProhibited) {
		t.Fatalf("RejectICMPHandler refused with %v, %v; want unreachable (prohibited), true", e, ok)
	}
	f = newTestFlow("sctp")
	netflow.RejectICMPHandler(netflow.TimeExceeded()).ServeFlow(context.Background(), f)
	if _, ok := f.ICMPError(); ok || !f.Rejected() {
		t.Fatal("RejectICMPHandler did not reject a flow of another network")
	}
}

func TestARefusedFlowIsNotAccepted(t *testing.T) {
	conn, peer := net.Pipe()
	defer conn.Close()
	defer peer.Close()
	f := flowtest.NewFlow("tcp", netip.MustParseAddrPort("192.0.2.1:443"), netip.MustParseAddrPort("10.0.0.2:40000"), conn)
	f.Drop()
	f.RejectICMP(netflow.Unreachable(netflow.PortUnreachable))
	f.Reject()
	if _, err := f.Accept(); err == nil {
		t.Fatal("Accept after Drop succeeded")
	}
	if _, ok := f.ICMPError(); ok || !f.Dropped() {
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
		_, v4, _, ok4 := netflow.Unreachable(tt.code).ICMPv4()
		_, v6, _, ok6 := netflow.Unreachable(tt.code).ICMPv6()
		if tt.code.String() != tt.name || v4 != tt.v4 || !ok4 || v6 != tt.v6 || !ok6 {
			t.Errorf("%d: %q, ICMPv4 code %d %v, ICMPv6 code %d %v; want %q, %d, %d", tt.code, tt.code, v4, ok4, v6, ok6, tt.name, tt.v4, tt.v6)
		}
	}
	for _, code := range []netflow.UnreachableCode{0, netflow.AdminProhibited + 1} {
		if _, _, _, ok := netflow.Unreachable(code).ICMPv4(); ok {
			t.Errorf("Unreachable(%d).ICMPv4 ok", code)
		}
		if _, _, _, ok := netflow.Unreachable(code).ICMPv6(); ok {
			t.Errorf("Unreachable(%d).ICMPv6 ok", code)
		}
		if want := fmt.Sprintf("UnreachableCode(%d)", code); code.String() != want {
			t.Errorf("String() = %q, want %q", code.String(), want)
		}
	}
}

// icmpMessage is the type, code and rest of the header of an ICMP message.
type icmpMessage struct {
	typ, code uint8
	rest      uint32
}

func TestICMPErrorsAreTheMessagesOfEachProtocol(t *testing.T) {
	for _, tt := range []struct {
		e      netflow.ICMPError
		name   string
		v4, v6 icmpMessage
	}{
		{netflow.Unreachable(netflow.HostUnreachable), "unreachable (host)", icmpMessage{3, 1, 0}, icmpMessage{1, 3, 0}},
		{netflow.Unreachable(netflow.AdminProhibited), "unreachable (prohibited)", icmpMessage{3, 13, 0}, icmpMessage{1, 1, 0}},
		{netflow.PacketTooBig(1000), "packet too big (mtu 1000)", icmpMessage{3, 4, 1000}, icmpMessage{}},
		{netflow.PacketTooBig(1500), "packet too big (mtu 1500)", icmpMessage{3, 4, 1500}, icmpMessage{2, 0, 1500}},
		{netflow.PacketTooBig(70000), "packet too big (mtu 70000)", icmpMessage{}, icmpMessage{2, 0, 70000}},
		{netflow.TimeExceeded(), "time exceeded", icmpMessage{11, 0, 0}, icmpMessage{3, 0, 0}},
	} {
		if got := tt.e.Error(); got != tt.name {
			t.Errorf("Error() = %q, want %q", got, tt.name)
		}
		typ, code, rest, ok := tt.e.ICMPv4()
		if got := (icmpMessage{typ, code, rest}); ok != (tt.v4 != icmpMessage{}) || ok && got != tt.v4 {
			t.Errorf("%v.ICMPv4() = %v, %v; want %v", tt.e, got, ok, tt.v4)
		}
		if ok {
			if back, ok := netflow.ParseICMPv4(typ, code, rest); !ok || back != tt.e {
				t.Errorf("ParseICMPv4 of %v = %v, %v; want it back", tt.e, back, ok)
			}
		}
		typ, code, rest, ok = tt.e.ICMPv6()
		if got := (icmpMessage{typ, code, rest}); ok != (tt.v6 != icmpMessage{}) || ok && got != tt.v6 {
			t.Errorf("%v.ICMPv6() = %v, %v; want %v", tt.e, got, ok, tt.v6)
		}
		if ok {
			if back, ok := netflow.ParseICMPv6(typ, code, rest); !ok || back != tt.e {
				t.Errorf("ParseICMPv6 of %v = %v, %v; want it back", tt.e, back, ok)
			}
		}
	}
	for _, e := range []netflow.ICMPError{{}, netflow.Unreachable(0), netflow.PacketTooBig(60)} {
		if _, _, _, ok := e.ICMPv4(); ok {
			t.Errorf("%v.ICMPv4() ok", e)
		}
		if _, _, _, ok := e.ICMPv6(); ok {
			t.Errorf("%v.ICMPv6() ok", e)
		}
	}
}

func TestICMPErrorAccessors(t *testing.T) {
	e := netflow.Unreachable(netflow.PortUnreachable)
	if code, ok := e.Unreachable(); !ok || code != netflow.PortUnreachable {
		t.Errorf("Unreachable() = %v, %v", code, ok)
	}
	if _, ok := e.PacketTooBig(); ok || e.TimeExceeded() {
		t.Error("a Destination Unreachable error is another")
	}
	if mtu, ok := netflow.PacketTooBig(1280).PacketTooBig(); !ok || mtu != 1280 {
		t.Errorf("PacketTooBig() = %v, %v", mtu, ok)
	}
	if !netflow.TimeExceeded().TimeExceeded() {
		t.Error("TimeExceeded() of a Time Exceeded error is false")
	}
}

func TestParseICMPMapsEachCode(t *testing.T) {
	for _, tt := range []struct {
		name string
		e    netflow.ICMPError
		want netflow.ICMPError
	}{
		{"v4 host unknown", must(netflow.ParseICMPv4(3, 7, 0)), netflow.Unreachable(netflow.HostUnreachable)},
		{"v4 net for TOS", must(netflow.ParseICMPv4(3, 11, 0)), netflow.Unreachable(netflow.NetUnreachable)},
		{"v4 host prohibited", must(netflow.ParseICMPv4(3, 10, 0)), netflow.Unreachable(netflow.AdminProhibited)},
		{"v4 frag needed, mtu in the low half", must(netflow.ParseICMPv4(3, 4, 0xdead_0578)), netflow.PacketTooBig(1400)},
		{"v6 reject route", must(netflow.ParseICMPv6(1, 6, 0)), netflow.Unreachable(netflow.AdminProhibited)},
		{"v6 beyond scope", must(netflow.ParseICMPv6(1, 2, 0)), netflow.Unreachable(netflow.NetUnreachable)},
	} {
		if tt.e != tt.want {
			t.Errorf("%s: %v, want %v", tt.name, tt.e, tt.want)
		}
	}
	for _, tt := range []struct {
		name string
		ok   bool
	}{
		{"v4 frag needed without an mtu", second(netflow.ParseICMPv4(3, 4, 0))},
		{"v4 protocol unreachable", second(netflow.ParseICMPv4(3, 2, 0))},
		{"v4 reassembly time exceeded", second(netflow.ParseICMPv4(11, 1, 0))},
		{"v4 echo reply", second(netflow.ParseICMPv4(0, 0, 0))},
		{"v6 packet too big without an mtu", second(netflow.ParseICMPv6(2, 0, 0))},
		{"v6 source routing error", second(netflow.ParseICMPv6(1, 7, 0))},
		{"v6 echo request", second(netflow.ParseICMPv6(128, 0, 0))},
	} {
		if tt.ok {
			t.Errorf("%s parsed as an ICMPError", tt.name)
		}
	}
}

func must(e netflow.ICMPError, ok bool) netflow.ICMPError {
	if !ok {
		return netflow.ICMPError{}
	}
	return e
}

func second(_ netflow.ICMPError, ok bool) bool { return ok }

func TestICMPErrorOf(t *testing.T) {
	syscallErr := func(errno syscall.Errno) error {
		return &net.OpError{Op: "dial", Net: "tcp", Err: os.NewSyscallError("connect", errno)}
	}
	for _, tt := range []struct {
		err  error
		want netflow.ICMPError
		ok   bool
	}{
		{netflow.TimeExceeded(), netflow.TimeExceeded(), true},
		{fmt.Errorf("socks: %w", netflow.PacketTooBig(1400)), netflow.PacketTooBig(1400), true},
		{fmt.Errorf("proxy: %w", netflow.ICMPError{}), netflow.ICMPError{}, false},
		{syscallErr(syscall.ECONNREFUSED), netflow.Unreachable(netflow.PortUnreachable), true},
		{fmt.Errorf("dial: %w", syscall.EHOSTUNREACH), netflow.Unreachable(netflow.HostUnreachable), true},
		{syscall.ENETUNREACH, netflow.Unreachable(netflow.NetUnreachable), true},
		{syscallErr(syscall.ECONNRESET), netflow.ICMPError{}, false},
		{errors.New("other"), netflow.ICMPError{}, false},
		{nil, netflow.ICMPError{}, false},
	} {
		if e, ok := netflow.ICMPErrorOf(tt.err); e != tt.want || ok != tt.ok {
			t.Errorf("ICMPErrorOf(%v) = %v, %v; want %v, %v", tt.err, e, ok, tt.want, tt.ok)
		}
	}
}

func TestIsReset(t *testing.T) {
	if !netflow.IsReset(&net.OpError{Op: "read", Net: "tcp", Err: os.NewSyscallError("read", syscall.ECONNRESET)}) {
		t.Error("IsReset of a read reset = false")
	}
	for _, err := range []error{nil, syscall.ECONNREFUSED, errors.New("other")} {
		if netflow.IsReset(err) {
			t.Errorf("IsReset(%v) = true", err)
		}
	}
}

// timeoutErr is a net.Error that timed out.
type timeoutErr struct{}

func (timeoutErr) Error() string   { return "timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

func TestRefuseForRefusesAsTheTargetDid(t *testing.T) {
	type refusal struct {
		rejected, dropped bool
		e                 netflow.ICMPError
	}
	rejected := refusal{rejected: true}
	for _, tt := range []struct {
		network string
		err     error
		want    refusal
	}{
		{"tcp", syscall.ECONNREFUSED, rejected},
		{"tcp", netflow.Unreachable(netflow.PortUnreachable), rejected},
		{"tcp", syscall.EHOSTUNREACH, refusal{rejected: true, e: netflow.Unreachable(netflow.HostUnreachable)}},
		{"tcp", fmt.Errorf("proxy: %w", netflow.Unreachable(netflow.AdminProhibited)), refusal{rejected: true, e: netflow.Unreachable(netflow.AdminProhibited)}},
		{"tcp", timeoutErr{}, refusal{rejected: true, dropped: true}},
		{"tcp", context.DeadlineExceeded, refusal{rejected: true, dropped: true}},
		{"tcp", errors.New("other"), rejected},
		{"tcp", context.Canceled, rejected},
		{"udp", syscall.ECONNREFUSED, refusal{rejected: true, e: netflow.Unreachable(netflow.PortUnreachable)}},
		{"udp", timeoutErr{}, rejected},
		{"icmp", netflow.TimeExceeded(), refusal{rejected: true, e: netflow.TimeExceeded()}},
		{"sctp", syscall.EHOSTUNREACH, rejected},
	} {
		f := newTestFlow(tt.network)
		netflow.RefuseFor(f, tt.err)
		e, _ := f.ICMPError()
		if got := (refusal{f.Rejected(), f.Dropped(), e}); got != tt.want {
			t.Errorf("RefuseFor a %s flow, %v: %+v, want %+v", tt.network, tt.err, got, tt.want)
		}
	}
}

func TestAsTakesAFlowAsTheFlowOfItsNetwork(t *testing.T) {
	for _, network := range []string{"tcp", "udp", "icmp", "sctp"} {
		f := newTestFlow(network)
		_, tcp := netflow.AsTCP(f)
		_, udp := netflow.AsUDP(f)
		_, icmp := netflow.AsICMP(f)
		if tcp != (network == "tcp") || udp != (network == "udp") || icmp != (network == "icmp") {
			t.Errorf("a %s flow, which is all three: AsTCP %v, AsUDP %v, AsICMP %v", network, tcp, udp, icmp)
		}
	}
	if _, ok := netflow.AsTCP(minimalFlow{"tcp"}); ok {
		t.Error("AsTCP of a flow that is no TCPFlow = true")
	}
}
