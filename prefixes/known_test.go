package prefixes

import (
	"net/netip"
	"slices"
	"testing"
)

func TestFamilies(t *testing.T) {
	v4, v6 := netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")
	for _, tc := range []struct {
		addresses []string
		want      []netip.Prefix
	}{
		{nil, nil},
		{[]string{"198.18.0.1/30"}, []netip.Prefix{v4}},
		{[]string{"fd00::1/64"}, []netip.Prefix{v6}},
		{[]string{"fd00::1/64", "198.18.0.1/30", "10.0.0.1/8"}, []netip.Prefix{v4, v6}},
		{[]string{"::ffff:10.0.0.1/128"}, []netip.Prefix{v6}},
	} {
		var addresses []netip.Prefix
		for _, s := range tc.addresses {
			addresses = append(addresses, netip.MustParsePrefix(s))
		}
		addresses = append(addresses, netip.Prefix{})
		if got := Families(addresses); !slices.Equal(got, tc.want) {
			t.Errorf("Families(%v) = %v, want %v", tc.addresses, got, tc.want)
		}
	}
}

func TestKnownBlocks(t *testing.T) {
	for name, list := range map[string]func() []netip.Prefix{"Reserved": Reserved, "NotRouted": NotRouted, "NAT64": NAT64} {
		ps := list()
		for i, p := range ps {
			if p != p.Masked() {
				t.Errorf("%s()[%d] = %v, not masked", name, i, p)
			}
			if i > 0 && ps[i-1].Addr().Is6() && p.Addr().Is4() {
				t.Errorf("%s() lists IPv4 %v after IPv6", name, p)
			}
		}
		ps[0] = netip.Prefix{}
		if list()[0] == ps[0] {
			t.Errorf("%s() shares its slice between calls", name)
		}
	}
	reserved := Reserved()
	for _, p := range NAT64() {
		if slices.ContainsFunc(reserved, p.Overlaps) {
			t.Errorf("Reserved() holds the NAT64 prefix %v", p)
		}
		if !slices.ContainsFunc(NotRouted(), func(q netip.Prefix) bool { return q.Contains(p.Addr()) && q.Bits() <= p.Bits() }) {
			t.Errorf("NotRouted() leaves the NAT64 prefix %v out, which it says lies within ::/8", p)
		}
	}
}
