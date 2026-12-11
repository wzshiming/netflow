// Package positive reads the settings that zero leaves to a default, as does a
// negative value where it means nothing else: a negative timeout would end
// what it bounds at once, and a negative count fit nothing.
package positive

import "cmp"

// Or returns v if it is positive, and else def.
func Or[T cmp.Ordered](v, def T) T {
	var zero T
	if v > zero {
		return v
	}
	return def
}
