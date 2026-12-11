// Package evict makes room in a map that holds as many entries as it may: it
// removes the entry that goes first, such as the one idle the longest.
package evict

// Least removes from m the entry whose value is the least by less, and returns
// that value; ok is false if m is empty. Finding it looks at every entry,
// which only a map at its limit pays for.
func Least[K comparable, V any](m map[K]V, less func(a, b V) bool) (v V, ok bool) {
	var least K
	for k, e := range m {
		if !ok || less(e, v) {
			least, v, ok = k, e, true
		}
	}
	if ok {
		delete(m, least)
	}
	return v, ok
}
