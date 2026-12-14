package netset

import (
	"cmp"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// PortRange is the ports from First to Last, both included. One with First
// above Last is invalid.
type PortRange struct {
	First, Last uint16
}

// IsValid reports whether r has a port: whether First is not above Last.
func (r PortRange) IsValid() bool {
	return r.First <= r.Last
}

// Contains reports whether r holds port.
func (r PortRange) Contains(port uint16) bool {
	return r.First <= port && port <= r.Last
}

// String returns r as "First..Last", or as the port alone if it has one: the
// form package rule reads.
func (r PortRange) String() string {
	if r.First == r.Last {
		return strconv.Itoa(int(r.First))
	}
	return fmt.Sprintf("%d..%d", r.First, r.Last)
}

// Ports is a set of ports, held in its simplest form: the fewest ranges that
// hold its ports, sorted, none of them next to another. The zero Ports is the
// empty set.
//
// A Ports is not changed by its methods, and may be used by several goroutines
// at once.
type Ports struct {
	list []PortRange
}

// PortsOf returns the set of the ports of ranges. They may overlap or lie next
// to one another; the invalid ones are skipped. The slice is not modified.
func PortsOf(ranges ...PortRange) Ports {
	return Ports{mergeRanges(ranges)}
}

// Ranges returns the ranges of s in its simplest form, in a new slice.
func (s Ports) Ranges() []PortRange {
	return slices.Clone(s.list)
}

// IsEmpty reports whether s holds no port.
func (s Ports) IsEmpty() bool {
	return len(s.list) == 0
}

// String returns the ranges of s, separated by commas, as package rule reads
// them.
func (s Ports) String() string {
	parts := make([]string, len(s.list))
	for i, r := range s.list {
		parts[i] = r.String()
	}
	return strings.Join(parts, ",")
}

// Contains reports whether s holds port. It takes as long as the logarithm of
// the number of ranges of s.
func (s Ports) Contains(port uint16) bool {
	// The range that may hold port is the first that does not end before it.
	i := s.firstNotBefore(port)
	return i < len(s.list) && s.list[i].First <= port
}

// firstNotBefore returns the index of the first range of s that does not end
// before port, len(s.list) if none.
func (s Ports) firstNotBefore(port uint16) int {
	return sort.Search(len(s.list), func(i int) bool { return s.list[i].Last >= port })
}

// Difference returns the set of the ports of s that are not in t.
func (s Ports) Difference(t Ports) Ports {
	var left []PortRange
	j := 0
	for _, a := range s.list {
		// The ranges of t that end before a are behind every range still to come of s as well.
		for j < len(t.list) && t.list[j].Last < a.First {
			j++
		}
		// next is the first port of a not yet carved or kept; it runs past a's end only when a is done, so it is held as an int.
		next := int(a.First)
		for k := j; k < len(t.list) && int(t.list[k].First) <= int(a.Last); k++ {
			b := t.list[k]
			if int(b.First) > next {
				left = append(left, PortRange{uint16(next), b.First - 1})
			}
			next = max(next, int(b.Last)+1)
		}
		if next <= int(a.Last) {
			left = append(left, PortRange{uint16(next), a.Last})
		}
	}
	return Ports{left}
}

// mergeRanges returns the ports of ranges in their simplest form, nil if none; the invalid ranges are skipped, and ranges is not modified.
func mergeRanges(ranges []PortRange) []PortRange {
	sorted := make([]PortRange, 0, len(ranges))
	for _, r := range ranges {
		if r.IsValid() {
			sorted = append(sorted, r)
		}
	}
	slices.SortFunc(sorted, func(a, b PortRange) int { return cmp.Compare(a.First, b.First) })
	var kept []PortRange
	for _, r := range sorted {
		// r joins the last kept when it overlaps it or starts right after it.
		if n := len(kept); n > 0 && int(r.First) <= int(kept[n-1].Last)+1 {
			kept[n-1].Last = max(kept[n-1].Last, r.Last)
			continue
		}
		kept = append(kept, r)
	}
	return kept
}
