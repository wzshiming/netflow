package domainname

import (
	"strings"
	"testing"
)

func TestCheck(t *testing.T) {
	for _, name := range []string{"example.com", "a-b_c.d0", "localhost", strings.Repeat("a", 63) + ".com"} {
		if err := Check(name); err != nil {
			t.Errorf("Check(%q) = %v, want nil", name, err)
		}
	}
	for _, name := range []string{"", "a..b", ".a", "a.", "Example.com", "a b", "a*.com", strings.Repeat("a", 64) + ".com"} {
		if err := Check(name); err == nil {
			t.Errorf("Check(%q) = nil, want an error", name)
		}
	}
}

func TestNormalize(t *testing.T) {
	if got := Normalize("Example.COM."); got != "example.com" {
		t.Errorf("Normalize = %q, want example.com", got)
	}
}
