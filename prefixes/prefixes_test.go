package prefixes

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
		if got := Difference(tc.set, tc.carved); !slices.Equal(got, tc.want) {
			t.Errorf("%s: Difference(%v, %v) = %v, want %v", tc.name, tc.set, tc.carved, got, tc.want)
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
		if got := Difference(all, tc.carved); !slices.Equal(got, tc.want) {
			t.Errorf("%s: Difference(%v, %v) = %v, want %v", tc.name, all, tc.carved, got, tc.want)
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

// BenchmarkLess carves n prefixes off all of IPv4, as a capture that leaves a list of destinations alone does.
func BenchmarkLess(b *testing.B) {
	all := parse("0.0.0.0/0")
	for _, n := range []int{100, 1000, 8000} {
		carved := benchPrefixes(n, 1)
		b.Run(fmt.Sprintf("carved=%d", n), func(b *testing.B) {
			b.ReportAllocs()
			for range b.N {
				Difference(all, carved)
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
		if got, want := Difference(set, carved), differenceOneByOne(slices.Clone(set), carved); !slices.Equal(got, want) {
			t.Fatalf("Difference(%v, %v) = %v, want %v", set, carved, got, want)
		}
	}
}

func TestLessLeavesItsArgumentsAsTheyWere(t *testing.T) {
	set, carved := parse("10.0.0.1/8", "10.0.0.0/7", "::/0"), parse("11.0.0.0/8", "10.128.0.0/9", "10.0.0.0/8")
	wantSet, wantCarved := slices.Clone(set), slices.Clone(carved)
	Difference(set, carved)
	if !slices.Equal(set, wantSet) || !slices.Equal(carved, wantCarved) {
		t.Errorf("Difference left its arguments as %v and %v, want them as they were, %v and %v", set, carved, wantSet, wantCarved)
	}
}
