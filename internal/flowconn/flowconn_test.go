package flowconn

import (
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
