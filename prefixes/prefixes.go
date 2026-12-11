// Package prefixes computes with sets of IP prefixes: the destinations a capture takes, or leaves alone, are such sets.
// It depends on the standard library alone.
package prefixes

import (
	"net/netip"
	"slices"
)

// Less returns the addresses of set without those of carved, as disjoint masked prefixes sorted with IPv4 first.
// The prefixes of set may overlap; the invalid ones of either are skipped.
func Less(set, carved []netip.Prefix) []netip.Prefix {
	var disjoint []netip.Prefix
	for _, p := range set {
		p = p.Masked()
		// Two prefixes overlap only when one holds the other: p goes when one held already covers it, else it replaces those it covers.
		if !p.IsValid() || slices.ContainsFunc(disjoint, func(d netip.Prefix) bool { return d.Overlaps(p) && d.Bits() <= p.Bits() }) {
			continue
		}
		disjoint = append(slices.DeleteFunc(disjoint, p.Overlaps), p)
	}
	return less(disjoint, carved)
}

// less returns set, whose prefixes are disjoint, without the addresses of carved, sorted with IPv4 first; it skips the invalid prefixes of carved.
func less(set, carved []netip.Prefix) []netip.Prefix {
	for _, p := range carved {
		if p = p.Masked(); p.IsValid() {
			set = without(set, p)
		}
	}
	// The prefixes are disjoint, so their addresses order them, and an IPv4 address sorts before an IPv6 one.
	slices.SortFunc(set, func(a, b netip.Prefix) int { return a.Addr().Compare(b.Addr()) })
	return set
}

// without returns set, whose prefixes are disjoint and masked, without the addresses of p, which is masked too.
func without(set []netip.Prefix, p netip.Prefix) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range set {
		switch {
		case s.Addr().BitLen() != p.Addr().BitLen() || !s.Overlaps(p):
			out = append(out, s)
		case p.Bits() <= s.Bits():
			// p covers s, which goes whole.
		default:
			// p lies within s: what is left of s is, at each length from below its own down to p's, the half that p is not in.
			for bits := s.Bits() + 1; bits <= p.Bits(); bits++ {
				out = append(out, otherHalf(p, bits))
			}
		}
	}
	return out
}

// otherHalf returns the prefix of that length next to the one p lies in: the two halve the prefix one bit shorter.
func otherHalf(p netip.Prefix, bits int) netip.Prefix {
	b := p.Addr().AsSlice()
	b[(bits-1)/8] ^= 0x80 >> ((bits - 1) % 8)
	addr, _ := netip.AddrFromSlice(b)
	return netip.PrefixFrom(addr, bits).Masked()
}
