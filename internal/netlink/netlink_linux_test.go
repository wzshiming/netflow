//go:build linux

package netlink

import (
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestRouteGetOfLoopbackLeavesThroughTheLoopbackInterface(t *testing.T) {
	lo, err := net.InterfaceByName("lo")
	if err != nil || lo.Flags&net.FlagUp == 0 {
		t.Skipf("no loopback interface that is up: %+v, %v", lo, err)
	}
	r, err := RouteGet(netip.MustParseAddr("127.0.0.1"))
	if err != nil {
		t.Fatalf("RouteGet(127.0.0.1): %v", err)
	}
	if r.Index != lo.Index || r.Type != unix.RTN_LOCAL {
		t.Errorf("RouteGet(127.0.0.1) = %+v, want a local route through lo, index %d", r, lo.Index)
	}
}

func TestParseRouteReadsTheLengthTheTypeAndTheInterface(t *testing.T) {
	b := make([]byte, unix.SizeofRtMsg)
	b[1], b[7] = 24, unix.RTN_UNICAST
	b = appendAttr(b, unix.RTA_OIF, binary.NativeEndian.AppendUint32(nil, 7))
	r, err := parseRoute(b)
	if want := (Route{Bits: 24, Type: unix.RTN_UNICAST, Index: 7}); err != nil || r != want {
		t.Errorf("parseRoute = %+v, %v; want %+v", r, err, want)
	}
	if _, err := parseRoute(b[:unix.SizeofRtMsg-1]); err == nil {
		t.Error("parseRoute of a message shorter than its header = nil, want an error")
	}
}

func TestAppendAttrPadsAndAttrsReadsBack(t *testing.T) {
	b := appendAttr(nil, 1, []byte{0xaa})
	b = appendAttr(b, 2, []byte{1, 2, 3, 4})
	if len(b) != 8+8 {
		t.Fatalf("len = %d, want 16: a 5-byte attribute pads to 8", len(b))
	}
	var got []string
	for typ, value := range attrs(append(b, 0xff, 0xff)) {
		got = append(got, string(rune('0'+typ))+":"+string(rune('0'+len(value))))
	}
	if len(got) != 2 || got[0] != "1:1" || got[1] != "2:4" {
		t.Errorf("attrs = %q, want [1:1 2:4], ignoring the truncated tail", got)
	}
}

func TestMonitorCloseEndsWait(t *testing.T) {
	m, err := Subscribe(RouteGroups)
	if err != nil {
		t.Skipf("Subscribe: %v", err)
	}
	waited := make(chan error, 1)
	go func() { waited <- m.Wait() }()
	time.Sleep(10 * time.Millisecond)
	m.Close()
	select {
	case err := <-waited:
		if err == nil {
			t.Error("Wait after Close = nil, want an error")
		}
	case <-time.After(5 * time.Second):
		t.Error("Wait did not return within 5s of Close")
	}
}
