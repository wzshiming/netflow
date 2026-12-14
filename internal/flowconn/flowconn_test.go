package flowconn

import (
	"errors"
	"io"
	"net"
	"testing"

	"github.com/wzshiming/netflow"
)

func TestCheckICMP(t *testing.T) {
	for _, tt := range []struct {
		e          netflow.ICMPError
		ipv4, ipv6 bool
	}{
		{netflow.Unreachable(netflow.AdminProhibited), true, true},
		{netflow.TimeExceeded(), true, true},
		{netflow.PacketTooBig(1000), true, false},
		{netflow.PacketTooBig(1 << 16), false, true},
		{netflow.Unreachable(0), false, false},
		{netflow.ICMPError{}, false, false},
	} {
		if err := CheckICMP(tt.e, false); (err == nil) != tt.ipv4 {
			t.Errorf("CheckICMP(%v, IPv4) = %v, want ok %v", tt.e, err, tt.ipv4)
		}
		if err := CheckICMP(tt.e, true); (err == nil) != tt.ipv6 {
			t.Errorf("CheckICMP(%v, IPv6) = %v, want ok %v", tt.e, err, tt.ipv6)
		}
	}
}

func TestAcceptUDPClosesAConnThatIsNoPacketConn(t *testing.T) {
	c, peer := net.Pipe()
	defer peer.Close()
	if _, err := AcceptUDP(c, nil); err == nil {
		t.Fatal("AcceptUDP of a pipe succeeded")
	}
	if _, err := c.Write([]byte{0}); !errors.Is(err, io.ErrClosedPipe) {
		t.Errorf("Write after the failed AcceptUDP = %v, want io.ErrClosedPipe", err)
	}
}

func TestAcceptPassesTheErrorOn(t *testing.T) {
	want := errors.New("refused")
	if _, err := AcceptTCP(nil, want); err != want {
		t.Errorf("AcceptTCP = %v, want %v", err, want)
	}
	if _, err := AcceptUDP(nil, want); err != want {
		t.Errorf("AcceptUDP = %v, want %v", err, want)
	}
	if _, err := AcceptICMP(nil, want); err != want {
		t.Errorf("AcceptICMP = %v, want %v", err, want)
	}
}
