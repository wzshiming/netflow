package netset

import (
	"math/rand/v2"
	"slices"
	"testing"
)

// portBits is a set of ports as one bit per port: what Ports holds is told by it.
type portBits [65536]bool

func bitsOf(ranges []PortRange) (b portBits) {
	for _, r := range ranges {
		for p := int(r.First); p <= int(r.Last); p++ {
			b[p] = true
		}
	}
	return b
}

// ranges returns b's ports in their simplest form.
func (b *portBits) ranges() []PortRange {
	var rs []PortRange
	for p := 0; p < len(b); p++ {
		if !b[p] {
			continue
		}
		first := p
		for p+1 < len(b) && b[p+1] {
			p++
		}
		rs = append(rs, PortRange{uint16(first), uint16(p)})
	}
	return rs
}

func TestPortsIsWhatOneBitPerPortTells(t *testing.T) {
	rng := rand.New(rand.NewPCG(7, 8))
	// The ranges are near 0, near 65535 and near 1000, so that they overlap, lie next to one another and reach the ends; some are invalid.
	port := func() uint16 {
		base := []int{0, 1000, 65535 - 40}[rng.IntN(3)]
		return uint16(base + rng.IntN(41))
	}
	draw := func() []PortRange {
		rs := make([]PortRange, rng.IntN(8))
		for i := range rs {
			a, b := port(), port()
			if rng.IntN(8) != 0 {
				a, b = min(a, b), max(a, b)
			}
			rs[i] = PortRange{a, b}
		}
		return rs
	}
	for range 3000 {
		x, y := draw(), draw()
		bx, by := bitsOf(slicesValid(x)), bitsOf(slicesValid(y))
		a, b := PortsOf(x...), PortsOf(y...)
		if got, want := a.Ranges(), bx.ranges(); !slices.Equal(got, want) {
			t.Fatalf("PortsOf(%v) = %v, want %v", x, got, want)
		}
		var union, both, left portBits
		for p := range bx {
			union[p], both[p], left[p] = bx[p] || by[p], bx[p] && by[p], bx[p] && !by[p]
		}
		if got, want := a.Union(b).Ranges(), union.ranges(); !slices.Equal(got, want) {
			t.Fatalf("%v.Union(%v) = %v, want %v", a, b, got, want)
		}
		if got, want := a.Intersection(b).Ranges(), both.ranges(); !slices.Equal(got, want) {
			t.Fatalf("%v.Intersection(%v) = %v, want %v", a, b, got, want)
		}
		if got, want := a.Difference(b).Ranges(), left.ranges(); !slices.Equal(got, want) {
			t.Fatalf("%v.Difference(%v) = %v, want %v", a, b, got, want)
		}
		for _, r := range y {
			p := r.First
			if got := a.Contains(p); got != bx[p] {
				t.Fatalf("%v.Contains(%d) = %v, want %v", a, p, got, bx[p])
			}
			all, any := r.IsValid(), false
			for q := int(r.First); q <= int(r.Last); q++ {
				all, any = all && bx[q], any || bx[q]
			}
			if got := a.ContainsRange(r); got != all {
				t.Fatalf("%v.ContainsRange(%v) = %v, want %v", a, r, got, all)
			}
			if got := a.Overlaps(r); got != any {
				t.Fatalf("%v.Overlaps(%v) = %v, want %v", a, r, got, any)
			}
		}
	}
}

func slicesValid(rs []PortRange) []PortRange {
	return slices.DeleteFunc(slices.Clone(rs), func(r PortRange) bool { return !r.IsValid() })
}

func TestParsePorts(t *testing.T) {
	for _, tc := range []struct {
		in, want string
	}{
		{"", ""},
		{" ", ""},
		{"80", "80"},
		{"443, 80 ,81..90", "80..90,443"},
		{"0..65535,22", "0..65535"},
		{"10 .. 20", "10..20"},
	} {
		got, err := ParsePorts(tc.in)
		if err != nil || got.String() != tc.want {
			t.Errorf("ParsePorts(%q) = %v, %v, want %s", tc.in, got, err, tc.want)
		}
		if again, err := ParsePorts(got.String()); err != nil || !again.Equal(got) {
			t.Errorf("ParsePorts(%q) = %v, %v, want %v", got.String(), again, err, got)
		}
	}
	for _, in := range []string{"x", "65536", "-1", "80,", "20..10", "1..2..3", "80..", "8000-8999"} {
		if got, err := ParsePorts(in); err == nil {
			t.Errorf("ParsePorts(%q) = %v, want an error", in, got)
		}
	}
}

func TestPortsEmptyAndAll(t *testing.T) {
	var none Ports
	if !none.IsEmpty() || none.Contains(0) || none.Overlaps(AllPorts().Ranges()[0]) || none.String() != "" {
		t.Errorf("the zero Ports is not the empty set")
	}
	all := AllPorts()
	if !all.Contains(0) || !all.Contains(65535) || !all.Difference(all).IsEmpty() || !all.Difference(none).Equal(all) {
		t.Errorf("AllPorts is not every port")
	}
	if PortsOf(PortRange{5, 4}).IsEmpty() != true || all.ContainsRange(PortRange{5, 4}) {
		t.Errorf("an invalid range counts")
	}
}
