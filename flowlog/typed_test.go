package flowlog

import (
	"context"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/flowtest"
)

// resetRecorder is the netflow.TCPConn of a flow, recording its Reset.
type resetRecorder struct {
	net.Conn
	reset atomic.Bool
}

func (c *resetRecorder) CloseWrite() error { return nil }
func (c *resetRecorder) Reset() error {
	c.reset.Store(true)
	return c.Close()
}

// icmpRecorder is the netflow.ICMPConn of a flow, recording its WriteICMP.
type icmpRecorder struct {
	net.Conn
	e netflow.ICMPError
}

func (c *icmpRecorder) WriteICMP(e netflow.ICMPError) error {
	c.e = e
	return nil
}

func TestHandlerServesTheFlowOfItsNetwork(t *testing.T) {
	_, logger := testLogger()
	target := netip.MustParseAddrPort("192.0.2.9:443")
	for network, is := range map[string]func(netflow.Flow) bool{
		"tcp":  func(f netflow.Flow) bool { _, ok := f.(netflow.TCPFlow); return ok },
		"udp":  func(f netflow.Flow) bool { _, ok := f.(netflow.UDPFlow); return ok },
		"icmp": func(f netflow.Flow) bool { _, ok := f.(netflow.ICMPFlow); return ok },
	} {
		var served netflow.Flow
		Handler(netflow.HandlerFunc(func(_ context.Context, f netflow.Flow) { served = f }), logger).
			ServeFlow(t.Context(), flowtest.NewFlow(network, target, testClient, nil))
		if !is(served) {
			t.Errorf("a %s flow was served as a %T", network, served)
		}
	}
}

func TestHandlerPassesTheResetOfATCPConnOnAndCountsItsBytes(t *testing.T) {
	captured, logger := testLogger()
	conn, peer := net.Pipe()
	defer peer.Close()
	rec := &resetRecorder{Conn: conn}
	go peer.Write([]byte("hello"))
	Handler(netflow.HandlerFunc(func(_ context.Context, f netflow.Flow) {
		tc, err := f.(netflow.TCPFlow).AcceptTCP()
		if err != nil {
			t.Errorf("AcceptTCP: %v", err)
			return
		}
		tc.Read(make([]byte, 5))
		tc.Reset()
	}), logger).ServeFlow(t.Context(), flowtest.NewFlow("tcp", netip.MustParseAddrPort("192.0.2.9:443"), testClient, rec))
	if !rec.reset.Load() {
		t.Error("the Reset did not reach the conn of the flow")
	}
	if got := durations.ReplaceAllString(captured.String(), " in T\n"); got != "198.18.0.1:4000 -> tcp 192.0.2.9:443\n198.18.0.1:4000 -> tcp 192.0.2.9:443 closed: read 0, written 5 bytes in T\n" {
		t.Errorf("logged %q", got)
	}
}

func TestHandlerPassesTheWriteICMPToOfAUDPConnOn(t *testing.T) {
	_, logger := testLogger()
	target := netip.MustParseAddrPort("192.0.2.9:53")
	session := flowtest.NewSession(testClient, target)
	Handler(netflow.HandlerFunc(func(_ context.Context, f netflow.Flow) {
		uc, err := f.(netflow.UDPFlow).AcceptUDP()
		if err != nil {
			t.Errorf("AcceptUDP: %v", err)
			return
		}
		if err := uc.WriteICMPTo(netflow.Unreachable(netflow.PortUnreachable), target); err != nil {
			t.Errorf("WriteICMPTo: %v", err)
		}
	}), logger).ServeFlow(t.Context(), flowtest.NewFlow("udp", target, testClient, session))
	if got := session.ICMPErrors(); len(got) != 1 || got[0] != (flowtest.SentICMP{Target: target, Err: netflow.Unreachable(netflow.PortUnreachable)}) {
		t.Errorf("the session was sent %v", got)
	}
}

func TestHandlerPassesTheWriteICMPOfAnICMPConnOn(t *testing.T) {
	_, logger := testLogger()
	conn, peer := net.Pipe()
	defer peer.Close()
	rec := &icmpRecorder{Conn: conn}
	Handler(netflow.HandlerFunc(func(_ context.Context, f netflow.Flow) {
		ic, err := f.(netflow.ICMPFlow).AcceptICMP()
		if err != nil {
			t.Errorf("AcceptICMP: %v", err)
			return
		}
		ic.WriteICMP(netflow.TimeExceeded())
	}), logger).ServeFlow(t.Context(), flowtest.NewFlow("icmp", netip.MustParseAddrPort("192.0.2.9:0"), netip.MustParseAddrPort("198.18.0.2:7"), rec))
	if rec.e != netflow.TimeExceeded() {
		t.Errorf("WriteICMP reached the conn with %v, want time exceeded", rec.e)
	}
}
