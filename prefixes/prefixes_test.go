package prefixes

import (
	"net/netip"
	"slices"
	"testing"
)

func parse(ss ...string) (ps []netip.Prefix) {
	for _, s := range ss {
		ps = append(ps, netip.MustParsePrefix(s))
	}
	return ps
}

func TestLessMergesOverlappingPrefixesBeforeCarving(t *testing.T) {
	for _, tc := range []struct {
		name        string
		set, carved []netip.Prefix
		want        []netip.Prefix
	}{
		{"a prefix within another, either order", parse("10.1.0.0/16", "10.0.0.0/8", "10.2.0.0/16"), nil, parse("10.0.0.0/8")},
		{"duplicates, unmasked and invalid ones", parse("10.0.0.1/8", "10.0.0.0/8", "::/0"), []netip.Prefix{{}}, parse("10.0.0.0/8", "::/0")},
		{"carving splits", parse("::/8", "127.0.0.0/8"), parse("::/9"), parse("127.0.0.0/8", "80::/9")},
		{"carving everything", parse("10.0.0.0/8"), parse("0.0.0.0/0"), nil},
	} {
		if got := Less(tc.set, tc.carved); !slices.Equal(got, tc.want) {
			t.Errorf("%s: Less(%v, %v) = %v, want %v", tc.name, tc.set, tc.carved, got, tc.want)
		}
	}
}

func TestLessSplitsAroundACarvedPrefixIntoTheFewestPrefixesSorted(t *testing.T) {
	all := parse("::/0", "0.0.0.0/0")
	for _, tc := range []struct {
		name   string
		carved []netip.Prefix
		want   []netip.Prefix
	}{
		{"one prefix leaves the other half at each length", parse("10.0.0.0/8", "::/0"),
			parse("0.0.0.0/5", "8.0.0.0/7", "11.0.0.0/8", "12.0.0.0/6", "16.0.0.0/4", "32.0.0.0/3", "64.0.0.0/2", "128.0.0.0/1")},
		{"two halves carved leave no trace of the split", parse("0.0.0.0/2", "64.0.0.0/2", "::/0"), parse("128.0.0.0/1")},
		{"a prefix within a carved one, in either order", parse("10.1.0.0/16", "0.0.0.0/1", "192.0.0.0/2", "192.168.0.0/16", "::/0"), parse("128.0.0.0/2")},
		{"a whole family", parse("0.0.0.0/0", "::/1"), parse("8000::/1")},
		{"an IPv4-mapped prefix carves nothing off IPv4", parse("::ffff:10.0.0.0/104", "::/0"), parse("0.0.0.0/0")},
		// 128.0.0.1/1 has host bits, which masking drops; the zero Prefix is invalid.
		{"an unmasked prefix and an invalid one", []netip.Prefix{netip.MustParsePrefix("128.0.0.1/1"), {}, netip.MustParsePrefix("::/0")}, parse("0.0.0.0/1")},
	} {
		if got := Less(all, tc.carved); !slices.Equal(got, tc.want) {
			t.Errorf("%s: Less(%v, %v) = %v, want %v", tc.name, all, tc.carved, got, tc.want)
		}
	}
}
