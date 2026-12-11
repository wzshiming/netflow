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
