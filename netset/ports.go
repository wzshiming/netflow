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
// form ParsePorts and package rule read.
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

// AllPorts returns the set of every port, 0 to 65535.
func AllPorts() Ports {
	return Ports{[]PortRange{{0, 65535}}}
}

// PortsOf returns the set of the ports of ranges. They may overlap or lie next
// to one another; the invalid ones are skipped. The slice is not modified.
func PortsOf(ranges ...PortRange) Ports {
	return Ports{mergeRanges(ranges)}
}

// ParsePorts parses a set of ports written as comma-separated ports and
// ranges, a range written with ".." between its first and its last port, such
// as "80,443,8000..8999", as package rule writes them. Spaces around each are ignored, and the
// empty string is the empty set.
func ParsePorts(s string) (Ports, error) {
	if strings.TrimSpace(s) == "" {
		return Ports{}, nil
	}
	var ranges []PortRange
	for part := range strings.SplitSeq(s, ",") {
		part = strings.TrimSpace(part)
		first, last, isRange := strings.Cut(part, "..")
		f, err := strconv.ParseUint(strings.TrimSpace(first), 10, 16)
		if err != nil {
			return Ports{}, fmt.Errorf("netset: port %q: want 0 to 65535", first)
		}
		l := f
		if isRange {
			if l, err = strconv.ParseUint(strings.TrimSpace(last), 10, 16); err != nil {
				return Ports{}, fmt.Errorf("netset: port %q: want 0 to 65535", last)
			}
			if l < f {
				return Ports{}, fmt.Errorf("netset: port range %q: first above last", part)
			}
		}
		ranges = append(ranges, PortRange{uint16(f), uint16(l)})
	}
	return PortsOf(ranges...), nil
}

// Ranges returns the ranges of s in its simplest form, in a new slice.
func (s Ports) Ranges() []PortRange {
	return slices.Clone(s.list)
}

// IsEmpty reports whether s holds no port.
func (s Ports) IsEmpty() bool {
	return len(s.list) == 0
}

// Equal reports whether s and t hold the same ports.
func (s Ports) Equal(t Ports) bool {
	return slices.Equal(s.list, t.list)
}

// String returns the ranges of s, separated by commas, as ParsePorts reads them.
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

// ContainsRange reports whether s holds every port of r; it reports false for
// an invalid r.
func (s Ports) ContainsRange(r PortRange) bool {
	if !r.IsValid() {
		return false
	}
	// No two ranges of s are next to one another, so a range s holds whole lies within one.
	i := s.firstNotBefore(r.First)
	return i < len(s.list) && s.list[i].First <= r.First && r.Last <= s.list[i].Last
}

// Overlaps reports whether s holds a port of r; it reports false for an
// invalid r.
func (s Ports) Overlaps(r PortRange) bool {
	if !r.IsValid() {
		return false
	}
	i := s.firstNotBefore(r.First)
	return i < len(s.list) && s.list[i].First <= r.Last
}

// firstNotBefore returns the index of the first range of s that does not end
// before port, len(s.list) if none.
func (s Ports) firstNotBefore(port uint16) int {
	return sort.Search(len(s.list), func(i int) bool { return s.list[i].Last >= port })
}

// Union returns the set of the ports in s or in any of others.
func (s Ports) Union(others ...Ports) Ports {
	lists := [][]PortRange{s.list}
	for _, t := range others {
		lists = append(lists, t.list)
	}
	return Ports{mergeRanges(slices.Concat(lists...))}
}

// Intersection returns the set of the ports in both s and t.
func (s Ports) Intersection(t Ports) Ports {
	var both []PortRange
	for i, j := 0, 0; i < len(s.list) && j < len(t.list); {
		a, b := s.list[i], t.list[j]
		if first, last := max(a.First, b.First), min(a.Last, b.Last); first <= last {
			both = append(both, PortRange{first, last})
		}
		// The range that ends first overlaps nothing further of the other set.
		if a.Last < b.Last {
			i++
		} else {
			j++
		}
	}
	return Ports{both}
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
