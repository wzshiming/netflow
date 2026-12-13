// Package evict makes room in a map that holds as many entries as it may: it
// removes an entry that goes first, such as one idle long.
package evict

// Sample is how many entries Least looks at: of a map of more, it removes
// the least of Sample of them, which the random order of a map's iteration
// picks, as Redis evicts its keys. The entry removed is then among the least
// few of the map, and making room costs the same however many it holds.
const Sample = 16

// Least removes from m the entry whose value is the least by less of Sample
// of its entries, of all of them if m holds no more, and returns that value;
// ok is false if m is empty.
func Least[K comparable, V any](m map[K]V, less func(a, b V) bool) (v V, ok bool) {
	var (
		least K
		seen  int
	)
	for k, e := range m {
		if !ok || less(e, v) {
			least, v, ok = k, e, true
		}
		if seen++; seen == Sample {
			break
		}
	}
	if ok {
		delete(m, least)
	}
	return v, ok
}
