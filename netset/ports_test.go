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
		var left portBits
		for p := range bx {
			left[p] = bx[p] && !by[p]
		}
		if got, want := a.Difference(b).Ranges(), left.ranges(); !slices.Equal(got, want) {
			t.Fatalf("%v.Difference(%v) = %v, want %v", a, b, got, want)
		}
		for _, r := range y {
			p := r.First
			if got := a.Contains(p); got != bx[p] {
				t.Fatalf("%v.Contains(%d) = %v, want %v", a, p, got, bx[p])
			}
		}
	}
}

func slicesValid(rs []PortRange) []PortRange {
	return slices.DeleteFunc(slices.Clone(rs), func(r PortRange) bool { return !r.IsValid() })
}

func TestPortsEmptyAndAll(t *testing.T) {
	var none Ports
	if !none.IsEmpty() || none.Contains(0) || none.String() != "" {
		t.Errorf("the zero Ports is not the empty set")
	}
	all := PortsOf(PortRange{0, 65535})
	if !all.Contains(0) || !all.Contains(65535) || !all.Difference(all).IsEmpty() || all.Difference(none).String() != "0..65535" {
		t.Errorf("all the ports are not every port")
	}
	if !PortsOf(PortRange{5, 4}).IsEmpty() {
		t.Errorf("an invalid range counts")
	}
	if got := PortsOf(PortRange{443, 443}, PortRange{80, 80}, PortRange{81, 90}).String(); got != "80..90,443" {
		t.Errorf("String = %q, want 80..90,443", got)
	}
}
