package evict

import "testing"

func TestLeastRemovesTheLeastEntry(t *testing.T) {
	m := map[string]int{"a": 3, "b": 1, "c": 2}
	less := func(a, b int) bool { return a < b }
	for _, want := range []int{1, 2, 3} {
		if v, ok := Least(m, less); !ok || v != want {
			t.Fatalf("Least = %d, %t; want %d, true", v, ok, want)
		}
	}
	if len(m) != 0 {
		t.Fatalf("m = %v after three evictions, want empty", m)
	}
	if v, ok := Least(m, less); ok {
		t.Fatalf("Least of an empty map = %d, true; want false", v)
	}
}

func TestLeastOfALargeMapRemovesOneOfTheLeast(t *testing.T) {
	const n = 4096
	less := func(a, b int) bool { return a < b }
	for range 100 {
		m := make(map[int]int, n)
		for i := range n {
			m[i] = i
		}
		v, ok := Least(m, less)
		if !ok || len(m) != n-1 {
			t.Fatalf("Least = %d, %t, leaving %d entries; want one removed", v, ok, len(m))
		}
		if _, held := m[v]; held {
			t.Fatalf("Least returned %d, still held", v)
		}
		// The least of 16 entries drawn from 4096 is past the least half
		// with a chance of 2^-16: a failure here is no bad luck.
		if v >= n/2 {
			t.Fatalf("Least removed %d of 0 to %d, not among the least half", v, n-1)
		}
	}
}

func BenchmarkLeastOfAFullMap(b *testing.B) {
	m := make(map[int]int, 4096)
	for i := range 4096 {
		m[i] = i
	}
	less := func(a, b int) bool { return a < b }
	b.ReportAllocs()
	for i := range b.N {
		Least(m, less)
		m[4096+i] = 4096 + i
	}
}
