// Package prefixes implements functions on sets of IP prefixes, such as the
// destinations a capture takes or leaves alone. It depends on the standard
// library alone.
//
// It names no blocks to leave alone: which ones a capture has to list follows
// from how it captures, so each capture keeps its own.
package prefixes

import (
	"net/netip"
	"slices"
	"sort"
)

// Difference returns the addresses of set that are not in carved, as disjoint
// masked prefixes sorted with IPv4 first. The prefixes of set, as those of
// carved, may overlap; the invalid ones of either are skipped. Neither slice is
// modified.
func Difference(set, carved []netip.Prefix) []netip.Prefix {
	carved = disjoint(carved)
	var left []netip.Prefix
	for _, s := range disjoint(set) {
		// The prefixes of carved that overlap s, the one that holds it or those within it, follow one another: the first is the first not wholly before s, and the last the one before the first wholly after it.
		from := sort.Search(len(carved), func(i int) bool {
			return carved[i].Addr().Compare(s.Addr()) >= 0 || carved[i].Contains(s.Addr())
		})
		upto := from + sort.Search(len(carved)-from, func(i int) bool { return !carved[from+i].Overlaps(s) })
		left = without(left, s, carved[from:upto])
	}
	return left
}

// disjoint returns the addresses of set as disjoint masked prefixes sorted by address, which puts IPv4 first; it skips the invalid prefixes of set.
func disjoint(set []netip.Prefix) []netip.Prefix {
	sorted := make([]netip.Prefix, 0, len(set))
	for _, p := range set {
		if p = p.Masked(); p.IsValid() {
			sorted = append(sorted, p)
		}
	}
	// A prefix that holds another sorts before it: its address is not above, and at the same address it is the shorter.
	slices.SortFunc(sorted, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	kept := sorted[:0]
	for _, p := range sorted {
		// Two prefixes overlap only when one holds the other, and the one holding p, if any, is the last kept: every prefix sorted between the two lies within it as well.
		if len(kept) > 0 && kept[len(kept)-1].Overlaps(p) {
			continue
		}
		kept = append(kept, p)
	}
	return kept
}

// without appends to left what s holds without the addresses of carved, in order: s is masked, and the prefixes of carved, disjoint, masked and sorted by address, all overlap it.
func without(left []netip.Prefix, s netip.Prefix, carved []netip.Prefix) []netip.Prefix {
	if len(carved) == 0 {
		return append(left, s)
	}
	if carved[0].Bits() <= s.Bits() {
		// It holds s, which goes whole.
		return left
	}
	// The prefixes of carved lie within s, each in one of its halves, those in the lower half first.
	lower, upper := halves(s)
	i := sort.Search(len(carved), func(i int) bool { return upper.Contains(carved[i].Addr()) })
	return without(without(left, lower, carved[:i]), upper, carved[i:])
}

// halves returns the two prefixes one bit longer than p, which is masked and not of full length, that halve it.
func halves(p netip.Prefix) (lower, upper netip.Prefix) {
	bits := p.Bits() + 1
	b := p.Addr().AsSlice()
	b[(bits-1)/8] |= 0x80 >> ((bits - 1) % 8)
	addr, _ := netip.AddrFromSlice(b)
	return netip.PrefixFrom(p.Addr(), bits), netip.PrefixFrom(addr, bits)
}
