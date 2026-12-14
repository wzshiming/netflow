package netset

import (
	"net/netip"
	"testing"
)

func TestUnmapPrefix(t *testing.T) {
	for _, tt := range []struct {
		in, want string
		ok       bool
	}{
		{"::ffff:192.0.2.0/120", "192.0.2.0/24", true},
		{"::ffff:192.0.2.1/128", "192.0.2.1/32", true},
		{"::ffff:0.0.0.0/96", "0.0.0.0/0", true},
		{"192.0.2.0/24", "192.0.2.0/24", true},
		{"2001:db8::/32", "2001:db8::/32", true},
		{"::/0", "::/0", true},
		// Shorter than /96, the network holds more than the IPv4-mapped addresses.
		{"::ffff:0.0.0.0/95", "", false},
	} {
		got, ok := UnmapPrefix(netip.MustParsePrefix(tt.in))
		if ok != tt.ok || (ok && got != netip.MustParsePrefix(tt.want)) {
			t.Errorf("UnmapPrefix(%s) = %v, %v; want %s, %v", tt.in, got, ok, tt.want, tt.ok)
		}
	}
}
