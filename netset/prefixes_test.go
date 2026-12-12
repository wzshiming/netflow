package netset

import (
	"encoding/binary"
	"fmt"
	"math/rand/v2"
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
		if got := difference(tc.set, tc.carved); !slices.Equal(got, tc.want) {
			t.Errorf("%s: difference(%v, %v) = %v, want %v", tc.name, tc.set, tc.carved, got, tc.want)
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
		if got := difference(all, tc.carved); !slices.Equal(got, tc.want) {
			t.Errorf("%s: difference(%v, %v) = %v, want %v", tc.name, all, tc.carved, got, tc.want)
		}
	}
}

// benchPrefixes returns n IPv4 prefixes of /8 to /24 that may hold one another.
func benchPrefixes(n int, seed uint64) []netip.Prefix {
	rng := rand.New(rand.NewPCG(seed, 1))
	prefixes := make([]netip.Prefix, n)
	for i := range prefixes {
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], rng.Uint32())
		prefixes[i] = netip.PrefixFrom(netip.AddrFrom4(b), 8+rng.IntN(17)).Masked()
	}
	return prefixes
}

// BenchmarkDifference carves n prefixes off all of IPv4, as a capture that leaves a list of destinations alone does.
func BenchmarkDifference(b *testing.B) {
	all := parse("0.0.0.0/0")
	for _, n := range []int{100, 1000, 8000} {
		carved := benchPrefixes(n, 1)
		b.Run(fmt.Sprintf("carved=%d", n), func(b *testing.B) {
			b.ReportAllocs()
			for range b.N {
				difference(all, carved)
			}
		})
	}
}

// differenceOneByOne is Difference as it carves one prefix after the other off the whole set, which takes as long as the two are long multiplied: what Difference returns is told by it.
func differenceOneByOne(set, carved []netip.Prefix) []netip.Prefix {
	var disjoint []netip.Prefix
	for _, p := range set {
		p = p.Masked()
		// Two prefixes overlap only when one holds the other: p goes when one held already covers it, else it replaces those it covers.
		if !p.IsValid() || slices.ContainsFunc(disjoint, func(d netip.Prefix) bool { return d.Overlaps(p) && d.Bits() <= p.Bits() }) {
			continue
		}
		disjoint = append(slices.DeleteFunc(disjoint, p.Overlaps), p)
	}
	for _, p := range carved {
		if p = p.Masked(); !p.IsValid() {
			continue
		}
		var out []netip.Prefix
		for _, s := range disjoint {
			switch {
			case s.Addr().BitLen() != p.Addr().BitLen() || !s.Overlaps(p):
				out = append(out, s)
			case p.Bits() <= s.Bits():
				// p covers s, which goes whole.
			default:
				// p lies within s: what is left of s is, at each length from below its own down to p's, the half that p is not in.
				for bits := s.Bits() + 1; bits <= p.Bits(); bits++ {
					b := p.Addr().AsSlice()
					b[(bits-1)/8] ^= 0x80 >> ((bits - 1) % 8)
					addr, _ := netip.AddrFromSlice(b)
					out = append(out, netip.PrefixFrom(addr, bits).Masked())
				}
			}
		}
		disjoint = out
	}
	// The prefixes are disjoint, so their addresses order them, and an IPv4 address sorts before an IPv6 one.
	slices.SortFunc(disjoint, func(a, b netip.Prefix) int { return a.Addr().Compare(b.Addr()) })
	return disjoint
}

func TestLessIsWhatCarvingOnePrefixAfterTheOtherLeaves(t *testing.T) {
	rng := rand.New(rand.NewPCG(5, 6))
	// The prefixes are of few addresses and of any length, so that they hold one another, are next to one another and are drawn twice; some have host bits, some are IPv4-mapped and some invalid.
	draw := func() []netip.Prefix {
		prefixes := make([]netip.Prefix, rng.IntN(12))
		for i := range prefixes {
			switch rng.IntN(10) {
			case 0:
				// The zero Prefix.
			case 1:
				prefixes[i] = netip.PrefixFrom(netip.AddrFrom16([16]byte{10: 0xff, 11: 0xff, 12: 10, 13: byte(rng.IntN(4) << 6)}), 96+rng.IntN(33))
			case 2, 3, 4:
				prefixes[i] = netip.PrefixFrom(netip.AddrFrom16([16]byte{0: 0xfd, 1: byte(rng.IntN(4) << 6), 15: byte(rng.IntN(4))}), rng.IntN(129))
			default:
				prefixes[i] = netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(rng.IntN(4) << 6), 0, byte(rng.IntN(4))}), rng.IntN(33))
			}
		}
		return prefixes
	}
	for range 20000 {
		set, carved := draw(), draw()
		if got, want := difference(set, carved), mergeNaive(differenceOneByOne(slices.Clone(set), carved)); !slices.Equal(got, want) {
			t.Fatalf("difference(%v, %v) = %v, want %v", set, carved, got, want)
		}
		a, b := PrefixesOf(set...), PrefixesOf(carved...)
		if got, want := a.Union(b).Prefixes(), mergeNaive(differenceOneByOne(slices.Concat(set, carved), nil)); !slices.Equal(got, want) {
			t.Fatalf("%v.Union(%v) = %v, want %v", a, b, got, want)
		}
		// What both hold is what a holds without what b leaves of it, as told by carving one prefix after the other.
		if got, want := a.Intersection(b).Prefixes(), mergeNaive(differenceOneByOne(set, differenceOneByOne(set, carved))); !slices.Equal(got, want) {
			t.Fatalf("%v.Intersection(%v) = %v, want %v", a, b, got, want)
		}
		// Matching a prefix is told by whether carving it off a changes a, and whether carving a off it leaves it whole.
		for _, p := range draw() {
			if !p.IsValid() {
				continue
			}
			one := []netip.Prefix{p}
			if got, want := a.ContainsPrefix(p), len(differenceOneByOne(one, set)) == 0; got != want {
				t.Fatalf("%v.ContainsPrefix(%v) = %v, want %v", a, p, got, want)
			}
			if got, want := a.Overlaps(p), !slices.Equal(differenceOneByOne(one, set), []netip.Prefix{p.Masked()}); got != want {
				t.Fatalf("%v.Overlaps(%v) = %v, want %v", a, p, got, want)
			}
			if got, want := a.Contains(p.Addr()), a.ContainsPrefix(netip.PrefixFrom(p.Addr(), p.Addr().BitLen())); got != want {
				t.Fatalf("%v.Contains(%v) = %v, want %v", a, p.Addr(), got, want)
			}
		}
	}
}

func TestLessLeavesItsArgumentsAsTheyWere(t *testing.T) {
	set, carved := parse("10.0.0.1/8", "10.0.0.0/7", "::/0"), parse("11.0.0.0/8", "10.128.0.0/9", "10.0.0.0/8")
	wantSet, wantCarved := slices.Clone(set), slices.Clone(carved)
	difference(set, carved)
	if !slices.Equal(set, wantSet) || !slices.Equal(carved, wantCarved) {
		t.Errorf("Difference left its arguments as %v and %v, want them as they were, %v and %v", set, carved, wantSet, wantCarved)
	}
}

// mergeNaive merges two prefixes of set that halve a third into that third, again and again until no two do: what Merge returns is told by it.
func mergeNaive(set []netip.Prefix) []netip.Prefix {
	set = slices.Clone(set)
	for merged := true; merged; {
		merged = false
		for i := 0; i < len(set) && !merged; i++ {
			for j := 0; j < len(set) && !merged; j++ {
				a, b := set[i], set[j]
				if i == j || a.Bits() != b.Bits() || a.Bits() == 0 {
					continue
				}
				parent := netip.PrefixFrom(a.Addr(), a.Bits()-1).Masked()
				if parent.Addr() == a.Addr() && a != b && parent.Contains(b.Addr()) {
					set[i] = parent
					set = slices.Delete(set, j, j+1)
					merged = true
				}
			}
		}
	}
	slices.SortFunc(set, func(a, b netip.Prefix) int { return a.Addr().Compare(b.Addr()) })
	return set
}

func TestMergeJoinsHalvesAndDropsWhatIsHeld(t *testing.T) {
	for _, tc := range []struct {
		name string
		set  []netip.Prefix
		want []netip.Prefix
	}{
		{"nothing", nil, nil},
		{"two halves", parse("10.128.0.0/9", "10.0.0.0/9"), parse("10.0.0.0/8")},
		{"halves of halves, in steps", parse("10.0.0.0/10", "10.64.0.0/11", "10.96.0.0/11", "10.128.0.0/9"), parse("10.0.0.0/8")},
		{"next to one another but not halves", parse("10.0.0.0/8", "11.0.0.0/8"), parse("10.0.0.0/7")},
		{"next to one another across a boundary", parse("11.0.0.0/8", "12.0.0.0/8"), parse("11.0.0.0/8", "12.0.0.0/8")},
		{"a prefix within another, a duplicate, an unmasked and an invalid one", []netip.Prefix{netip.MustParsePrefix("10.1.0.0/16"), {}, netip.MustParsePrefix("10.0.0.1/8"), netip.MustParsePrefix("10.0.0.0/8")}, parse("10.0.0.0/8")},
		{"the halves of a family", parse("::/1", "8000::/1", "0.0.0.0/1", "128.0.0.0/1"), parse("0.0.0.0/0", "::/0")},
		{"IPv4 and IPv4-mapped do not merge", parse("0.0.0.0/1", "::ffff:128.0.0.0/97"), parse("0.0.0.0/1", "::ffff:128.0.0.0/97")},
	} {
		if got := merge(tc.set); !slices.Equal(got, tc.want) {
			t.Errorf("%s: merge(%v) = %v, want %v", tc.name, tc.set, got, tc.want)
		}
	}
}

func TestPrefixesUnionMergesAllItsSets(t *testing.T) {
	a, b := PrefixesOf(parse("10.0.0.0/9", "192.168.0.0/24")...), PrefixesOf(parse("10.128.0.0/9", "192.168.1.0/24", "fd00::/8")...)
	want := parse("10.0.0.0/8", "192.168.0.0/23", "fd00::/8")
	if got := a.Union(b).Prefixes(); !slices.Equal(got, want) {
		t.Errorf("%v.Union(%v) = %v, want %v", a, b, got, want)
	}
	if got := (Prefixes{}).Union(); !got.IsEmpty() {
		t.Errorf("Prefixes{}.Union() = %v, want the empty set", got)
	}
}

func TestDifferenceLeavesNoTwoHalvesApart(t *testing.T) {
	// 10.0.0.0/9 and 10.128.0.0/9 are left from two prefixes of set apart.
	set, carved := parse("10.0.0.0/9", "10.128.0.0/10", "10.192.0.0/10"), parse("10.192.0.0/10")
	if got, want := difference(set, carved), parse("10.0.0.0/9", "10.128.0.0/10"); !slices.Equal(got, want) {
		t.Errorf("difference(%v, %v) = %v, want %v", set, carved, got, want)
	}
	set = parse("10.0.0.0/9", "10.128.0.0/9", "11.0.0.0/8")
	if got, want := difference(set, nil), parse("10.0.0.0/7"); !slices.Equal(got, want) {
		t.Errorf("difference(%v, nil) = %v, want %v", set, got, want)
	}
}

func TestPrefixesLeavesItsArgumentsAsTheyWere(t *testing.T) {
	a := parse("10.128.0.0/9", "10.0.0.0/9", "10.0.0.1/8")
	want := slices.Clone(a)
	set := PrefixesOf(a...)
	if !slices.Equal(a, want) {
		t.Errorf("PrefixesOf left its argument as %v, want it as it was, %v", a, want)
	}
	got := set.Prefixes()
	got[0] = netip.Prefix{}
	if set.Prefixes()[0] != netip.MustParsePrefix("10.0.0.0/8") {
		t.Errorf("changing what Prefixes returned changed the set to %v", set)
	}
}

func TestPrefixesMatchesAddresses(t *testing.T) {
	set := PrefixesOf(parse("10.0.0.0/8", "192.168.1.0/24", "fd00::/8")...)
	for _, tc := range []struct {
		addr string
		want bool
	}{
		{"10.0.0.0", true},
		{"10.255.255.255", true},
		{"11.0.0.0", false},
		{"9.255.255.255", false},
		{"192.168.1.7", true},
		{"192.168.2.1", false},
		{"fd12::1", true},
		{"fe80::1", false},
		{"::ffff:10.0.0.1", false},
	} {
		if got := set.Contains(netip.MustParseAddr(tc.addr)); got != tc.want {
			t.Errorf("%v.Contains(%s) = %v, want %v", set, tc.addr, got, tc.want)
		}
	}
	if (Prefixes{}).Contains(netip.MustParseAddr("10.0.0.1")) || set.Contains(netip.Addr{}) {
		t.Errorf("the empty set or the zero Addr matched")
	}
	for _, tc := range []struct {
		prefix                   string
		containsPrefix, overlaps bool
	}{
		{"10.1.0.0/16", true, true},
		{"10.0.0.0/8", true, true},
		{"10.0.0.0/7", false, true},
		{"0.0.0.0/0", false, true},
		{"192.168.0.0/16", false, true},
		{"11.0.0.0/8", false, false},
		{"10.1.2.3/8", true, true},
	} {
		p := netip.MustParsePrefix(tc.prefix)
		if got := set.ContainsPrefix(p); got != tc.containsPrefix {
			t.Errorf("%v.ContainsPrefix(%v) = %v, want %v", set, p, got, tc.containsPrefix)
		}
		if got := set.Overlaps(p); got != tc.overlaps {
			t.Errorf("%v.Overlaps(%v) = %v, want %v", set, p, got, tc.overlaps)
		}
	}
	if set.ContainsPrefix(netip.Prefix{}) || set.Overlaps(netip.Prefix{}) {
		t.Errorf("the zero Prefix matched")
	}
}

func TestPrefixesString(t *testing.T) {
	if got, want := PrefixesOf(parse("fd00::/8", "10.0.0.0/9", "10.128.0.0/9")...).String(), "10.0.0.0/8,fd00::/8"; got != want {
		t.Errorf("String() = %q, want %q", got, want)
	}
	if !PrefixesOf(parse("10.0.0.0/9", "10.128.0.0/9")...).Equal(PrefixesOf(parse("10.0.0.0/8")...)) {
		t.Errorf("two forms of one set are not Equal")
	}
}
