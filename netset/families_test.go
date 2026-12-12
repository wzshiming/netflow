package netset

import (
	"net/netip"
	"slices"
	"testing"
)

func TestCapturedCoversOnlyTheFamiliesWithAnAddress(t *testing.T) {
	v4, v6 := netip.MustParsePrefix("198.18.0.1/30"), netip.MustParsePrefix("fd00:6a77:7761::1/64")
	all4, all6 := netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")
	for _, tc := range []struct {
		name      string
		addresses []netip.Prefix
		want      []netip.Prefix
	}{
		{"none", nil, nil},
		{"ipv4", []netip.Prefix{v4}, []netip.Prefix{all4}},
		{"ipv6", []netip.Prefix{v6}, []netip.Prefix{all6}},
		{"both, IPv4 first", []netip.Prefix{v6, v4}, []netip.Prefix{all4, all6}},
	} {
		if got := captured(tc.addresses, nil); !slices.Equal(got, tc.want) {
			t.Errorf("%s: captured(%v, nil) = %v, want %v", tc.name, tc.addresses, got, tc.want)
		}
	}
}

func TestCapturedCarvesMaskedPrefixesAndSkipsInvalidOnes(t *testing.T) {
	addresses := []netip.Prefix{netip.MustParsePrefix("198.18.0.1/30")}
	// 128.0.0.1/1 has host bits, which masking drops; the zero Prefix is invalid.
	got := captured(addresses, []netip.Prefix{netip.MustParsePrefix("128.0.0.1/1"), {}})
	if want := []netip.Prefix{netip.MustParsePrefix("0.0.0.0/1")}; !slices.Equal(got, want) {
		t.Errorf("Captured = %v, want %v", got, want)
	}
}

func TestCapturedSplitsAroundACarvedPrefixIntoTheFewestPrefixesSorted(t *testing.T) {
	prefixes := func(ss ...string) (ps []netip.Prefix) {
		for _, s := range ss {
			ps = append(ps, netip.MustParsePrefix(s))
		}
		return ps
	}
	addresses := prefixes("fd00::1/64", "198.18.0.1/30")
	for _, tc := range []struct {
		name   string
		carved []netip.Prefix
		want   []netip.Prefix
	}{
		{"one prefix leaves the other half at each length", prefixes("10.0.0.0/8", "::/0"),
			prefixes("0.0.0.0/5", "8.0.0.0/7", "11.0.0.0/8", "12.0.0.0/6", "16.0.0.0/4", "32.0.0.0/3", "64.0.0.0/2", "128.0.0.0/1")},
		{"two halves carved leave no trace of the split", prefixes("0.0.0.0/2", "64.0.0.0/2", "::/0"), prefixes("128.0.0.0/1")},
		{"a prefix within a carved one, in either order", prefixes("10.1.0.0/16", "0.0.0.0/1", "192.0.0.0/2", "192.168.0.0/16", "::/0"), prefixes("128.0.0.0/2")},
		{"a whole family", prefixes("0.0.0.0/0", "::/1"), prefixes("8000::/1")},
		{"an IPv4-mapped prefix carves nothing off IPv4", prefixes("::ffff:10.0.0.0/104", "::/0"), prefixes("0.0.0.0/0")},
	} {
		if got := captured(addresses, tc.carved); !slices.Equal(got, tc.want) {
			t.Errorf("%s: captured(%v) = %v, want %v", tc.name, tc.carved, got, tc.want)
		}
	}
}

// captured returns the families of addresses less carved, as a capture that takes every destination of its families but carved routes them.
func captured(addresses, carved []netip.Prefix) []netip.Prefix {
	return Families(addresses).Difference(PrefixesOf(carved...)).Prefixes()
}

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
		if got := Families(addresses).Prefixes(); !slices.Equal(got, tc.want) {
			t.Errorf("Families(%v) = %v, want %v", tc.addresses, got, tc.want)
		}
	}
}
