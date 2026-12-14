package rule

import (
	"slices"
	"testing"
)

func TestProcess(t *testing.T) {
	for _, test := range []struct {
		name     string
		rules    []string
		captured bool
		want     []string
	}{
		{"the system decides it all", []string{"pass->@reserved", "reject:tcp->81", "tcp", "udp"}, true, nil},
		{"a name is decided in the process", []string{"pass->@reserved", "web=tcp->80", "tcp"}, true, []string{"web=tcp->80", "tcp"}},
		{"before the first rule that sniffs", []string{"pass->@reserved", "reject:tcp->81", "reject:quic", "tcp", "udp"}, true, []string{"reject:quic", "tcp", "udp"}},
		{"after the first rule that sniffs", []string{"pass->@reserved", "reject:tls", "pass->10.0.0.0/8", "reject:tcp->81", "tcp"}, true, []string{"reject:tls", "pass->10.0.0.0/8", "reject:tcp->81", "tcp"}},
		{"a capture rule before it", []string{"tcp->22", "pass:http", "tcp"}, true, []string{"tcp->22", "pass:http", "tcp"}},

		{"the routes take every destination", []string{"tcp", "udp"}, false, []string{"tcp", "udp"}},
		{"what the routes leave out", []string{"pass->@reserved", "pass:udp->67..68", "reject:quic", "tcp", "pass:udp"}, false, []string{"pass:udp->67..68", "reject:quic", "tcp"}},
		{"let through after it is routed", []string{"tcp->10.1.0.0/16", "pass->10.0.0.0/8", "tcp"}, false, []string{"tcp->10.1.0.0/16", "pass->10.0.0.0/8", "tcp"}},
		{"nothing captured", []string{"pass->@reserved", "pass:tcp"}, false, nil},
	} {
		var rules []Rule
		for _, text := range test.rules {
			r, err := Parse(text)
			if err != nil {
				t.Fatalf("%s: Parse(%q): %v", test.name, text, err)
			}
			rules = append(rules, r)
		}
		var got []string
		for _, r := range Process(rules, test.captured) {
			got = append(got, r.String())
		}
		if !slices.Equal(got, test.want) {
			t.Errorf("%s: Process(%q, %v) = %q, want %q", test.name, test.rules, test.captured, got, test.want)
		}
	}
}
