// Package domainname reads the domain names that package netflow and its
// sniffer carry, in the one form they are compared in.
package domainname

import (
	"fmt"
	"strings"
)

// Normalize returns name in lower case without a trailing dot.
func Normalize(name string) string {
	return strings.ToLower(strings.TrimSuffix(name, "."))
}

// Check reports why name, normalized, is no domain name: an empty label, a
// label longer than 63 bytes, or one with a byte other than a lower-case
// letter, a digit, '-' or '_'.
func Check(name string) error {
	for label := range strings.SplitSeq(name, ".") {
		if label == "" {
			return fmt.Errorf("empty label")
		}
		if len(label) > 63 {
			return fmt.Errorf("label %q longer than 63 bytes", label)
		}
		for _, c := range []byte(label) {
			if !('a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '-' || c == '_') {
				return fmt.Errorf("label %q has byte %q, want letters, digits, '-' and '_'", label, c)
			}
		}
	}
	return nil
}
