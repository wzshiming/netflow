// Package netset implements sets of IP addresses and of ports: building them
// in their simplest form, taking their union, intersection and difference,
// and matching an address or a port against them. It is a module of its own,
// which depends on the standard library alone.
//
// It names no blocks to leave alone: which ones a capture has to list follows
// from how it captures, so each capture keeps its own.
package netset

import (
	"net/netip"
	"slices"
	"sort"
	"strings"
)

// Prefixes is a set of IP addresses, held in its simplest form: the fewest
// prefixes that hold its addresses, disjoint, masked and sorted with IPv4
// first. The zero Prefixes is the empty set. An IPv4-mapped IPv6 address is an
// IPv6 address, which no IPv4 prefix holds: Unmap one to match it as IPv4,
// and take a prefix of them as IPv4 with [UnmapPrefix].
//
// A Prefixes is not changed by its methods, and may be used by several
// goroutines at once.
type Prefixes struct {
	list []netip.Prefix
}

// PrefixesOf returns the set of the addresses of prefixes. They may overlap or
// lie next to one another; the invalid ones are skipped. The slice is not
// modified.
func PrefixesOf(prefixes ...netip.Prefix) Prefixes {
	return Prefixes{merge(prefixes)}
}

// Prefixes returns the prefixes of s in its simplest form, in a new slice.
func (s Prefixes) Prefixes() []netip.Prefix {
	return slices.Clone(s.list)
}

// IsEmpty reports whether s holds no address.
func (s Prefixes) IsEmpty() bool {
	return len(s.list) == 0
}

// Equal reports whether s and t hold the same addresses.
func (s Prefixes) Equal(t Prefixes) bool {
	return slices.Equal(s.list, t.list)
}

// String returns the prefixes of s, separated by commas.
func (s Prefixes) String() string {
	parts := make([]string, len(s.list))
	for i, p := range s.list {
		parts[i] = p.String()
	}
	return strings.Join(parts, ",")
}

// Contains reports whether s holds addr. It takes as long as the logarithm of
// the number of prefixes of s.
func (s Prefixes) Contains(addr netip.Addr) bool {
	p := s.holder(addr)
	return p.IsValid() && p.Contains(addr)
}

// ContainsPrefix reports whether s holds every address of p, which is masked
// first; it reports false for an invalid p.
func (s Prefixes) ContainsPrefix(p netip.Prefix) bool {
	if p = p.Masked(); !p.IsValid() {
		return false
	}
	// A prefix that s holds whole lies within one of its prefixes, as each of these is the longest that s holds whole.
	q := s.holder(p.Addr())
	return q.IsValid() && q.Bits() <= p.Bits() && q.Contains(p.Addr())
}

// Overlaps reports whether s holds an address of p; it reports false for an
// invalid p.
func (s Prefixes) Overlaps(p netip.Prefix) bool {
	if p = p.Masked(); !p.IsValid() {
		return false
	}
	// The prefixes of s that p overlaps are the one that holds its address, if any, and those that lie within it, the first of which follows that one.
	i := sort.Search(len(s.list), func(i int) bool { return s.list[i].Addr().Compare(p.Addr()) > 0 })
	return i > 0 && s.list[i-1].Overlaps(p) || i < len(s.list) && s.list[i].Overlaps(p)
}

// holder returns the last prefix of s whose address is not above addr, the only one that may hold it, or the zero Prefix if there is none.
func (s Prefixes) holder(addr netip.Addr) netip.Prefix {
	i := sort.Search(len(s.list), func(i int) bool { return s.list[i].Addr().Compare(addr) > 0 })
	if i == 0 {
		return netip.Prefix{}
	}
	return s.list[i-1]
}

// Union returns the set of the addresses in s or in any of others.
func (s Prefixes) Union(others ...Prefixes) Prefixes {
	lists := [][]netip.Prefix{s.list}
	for _, t := range others {
		lists = append(lists, t.list)
	}
	return Prefixes{merge(slices.Concat(lists...))}
}

// Intersection returns the set of the addresses in both s and t.
func (s Prefixes) Intersection(t Prefixes) Prefixes {
	return Prefixes{difference(s.list, difference(s.list, t.list))}
}

// Difference returns the set of the addresses of s that are not in t.
func (s Prefixes) Difference(t Prefixes) Prefixes {
	return Prefixes{difference(s.list, t.list)}
}

// merge returns the addresses of set in their simplest form, nil if none; the invalid prefixes of set are skipped, and set is not modified.
func merge(set []netip.Prefix) []netip.Prefix {
	return aggregate(disjoint(set))
}

// difference returns the addresses of set that are not in carved, in their simplest form; the prefixes of either may overlap, their invalid ones are skipped, and neither slice is modified.
func difference(set, carved []netip.Prefix) []netip.Prefix {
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
	return aggregate(left)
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

// aggregate merges, in place, each two prefixes of set that halve a third into
// that third, until no two do, and returns what is left: the fewest prefixes
// that hold the addresses of set, which is disjoint, masked and sorted by
// address.
func aggregate(set []netip.Prefix) []netip.Prefix {
	kept := set[:0]
	for _, p := range set {
		// The prefixes kept are merged already, so p can merge only with the last, and what the two make only with the one before them.
		for len(kept) > 0 && halve(kept[len(kept)-1], p) {
			p = netip.PrefixFrom(p.Addr(), p.Bits()-1).Masked()
			kept = kept[:len(kept)-1]
		}
		kept = append(kept, p)
	}
	if len(kept) == 0 {
		return nil
	}
	return kept
}

// halve reports whether lower and upper, masked, are the two halves of one prefix, in that order.
func halve(lower, upper netip.Prefix) bool {
	if lower.Bits() != upper.Bits() || lower.Bits() == 0 || lower == upper {
		return false
	}
	parent := netip.PrefixFrom(lower.Addr(), lower.Bits()-1).Masked()
	return parent.Addr() == lower.Addr() && parent.Contains(upper.Addr())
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
