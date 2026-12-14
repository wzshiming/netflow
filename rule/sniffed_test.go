package rule

import (
	"testing"
)

// TestCheckSniffed checks the rules that sniff a rule before them covers, and those it does not: a protocol or domains it is not sure to match.
func TestCheckSniffed(t *testing.T) {
	for _, test := range []struct {
		earlier, later string
		covers         bool
	}{
		{"tcp", "tls->example.com", true},
		{"tls", "tls->example.com:443", true},
		{"tls", "http", false},
		{"tls->example.com", "tcp->example.com", false},
		{"tcp->*.example.com", "tcp->a.example.com,*.b.example.com,x*y.example.com", true},
		{"tcp->*.example.com", "tcp->example.com", false},
		{"tcp->*.example.com", "tcp->*example.com", false},
		{"tcp->*.example.com", "tcp->a.example.*", false},
		{"tcp->a*.example.com", "tcp->ab.example.com", false},
		{"tcp->example.com,10.0.0.0/8", "tcp->example.com", true},
		{"tcp->example.com", "tcp->10.0.0.0/8", false},
		{"tcp->10.0.0.0/8", "tcp->example.com", false},
		{"tcp->0.0.0.0/0,::/0", "tcp->example.com", false},
		{"udp->example.com", "quic->example.com", true},
		{"unknown", "tcp:unknown->22", true},
		{"tcp:unknown", "unknown", false},
		{"unknown", "tls", false},
		{"tcp", "tcp:unknown", true},
	} {
		rules := mustParse(t, test.earlier, test.later)
		if got := rules[0].covers(rules[1]); got != test.covers {
			t.Errorf("%q covers %q = %v, want %v", test.earlier, test.later, got, test.covers)
		}
	}
}

// TestMatchesDomain checks the domains a pattern matches, its "*" any characters, dots included.
func TestMatchesDomain(t *testing.T) {
	for _, test := range []struct {
		pattern, domain string
		want            bool
	}{
		{"example.com", "example.com", true},
		{"example.com", "a.example.com", false},
		{"*.example.com", "a.example.com", true},
		{"*.example.com", "a.b.example.com", true},
		{"*.example.com", "example.com", false},
		{"*.example.com", "badexample.com", false},
		{"img*.example.com", "img.example.com", true},
		{"img*.example.com", "img2.example.com", true},
		{"img*.example.com", "img.a.example.com", true},
		{"img*.example.com", "aimg.example.com", false},
		{"example.*", "example.co.uk", true},
		{"*a*b*.com", "xaybz.com", true},
		{"*a*b*.com", "xbya.com", false},
	} {
		if got := matchesDomain(test.pattern, test.domain); got != test.want {
			t.Errorf("matchesDomain(%q, %q) = %v, want %v", test.pattern, test.domain, got, test.want)
		}
	}
}
