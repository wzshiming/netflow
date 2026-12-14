// Package domainname reads the domain names that package netflow and its
// sniffer carry, in the one form they are compared in, and the patterns the
// rules and the DomainMux of netflow match them by.
package domainname

import (
	"fmt"
	"path"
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

// CheckPattern reports why pattern is not a pattern of domains, as the rules
// and the DomainMux of netflow match them by: labels joined by ".", of
// lower-case letters, digits, "-", "_" and "*", which matches any characters,
// dots included, the last label not a number. "example.com" matches that
// domain alone, "*.example.com" every domain under it, and "*" every domain.
func CheckPattern(pattern string) error {
	switch {
	case strings.HasSuffix(pattern, "."):
		return fmt.Errorf("%q ends with a dot, which a domain is written without: %q", pattern, strings.TrimRight(pattern, "."))
	case strings.HasPrefix(pattern, "."):
		return fmt.Errorf("%q starts with a dot: write %q for the domains under %s, and %q for itself", pattern, "*"+pattern, pattern[1:], pattern[1:])
	case len(pattern) > 253:
		return fmt.Errorf("%q is longer than 253 characters, which no domain is", pattern)
	}
	labels := strings.Split(pattern, ".")
	for _, label := range labels {
		switch {
		case label == "":
			return fmt.Errorf("%q has an empty label", pattern)
		case len(label) > 63:
			return fmt.Errorf("%q has a label longer than 63 characters, which no domain has", pattern)
		}
		if i := strings.IndexFunc(label, func(c rune) bool {
			return !('a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '-' || c == '_' || c == '*')
		}); i >= 0 {
			hint := ""
			if lower := strings.ToLower(pattern); lower != pattern && CheckPattern(lower) == nil {
				hint = fmt.Sprintf(": a domain is matched in lower case, %q", lower)
			}
			return fmt.Errorf("%q has %q, a domain is made of lower-case letters, digits, \"-\", \"_\" and \"*\", which matches any characters%s", pattern, label[i:i+1], hint)
		}
	}
	if isDigits(labels[len(labels)-1]) {
		return fmt.Errorf("%q ends with a number, which no domain does", pattern)
	}
	return nil
}

// Match reports whether domain, normalized, is matched by pattern, whose "*"
// matches any characters, dots included: that of path.Match, as no domain has
// a "/", nor a pattern any other character path.Match reads, see CheckPattern.
func Match(pattern, domain string) bool {
	ok, _ := path.Match(pattern, domain)
	return ok
}

// Literal returns how many characters of pattern are no "*", which a domain
// matched by it has as they are: of two patterns that match a domain, that of
// more of them tells it more closely.
func Literal(pattern string) int {
	return len(pattern) - strings.Count(pattern, "*")
}

// isDigits reports whether s is made of decimal digits, at least one.
func isDigits(s string) bool {
	return s != "" && !strings.ContainsFunc(s, func(c rune) bool { return c < '0' || c > '9' })
}
