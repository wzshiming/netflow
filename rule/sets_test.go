package rule

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
)

// TestSets checks the sets of the rules: which are refused, that the rules match the networks of the sets they name once resolved, and that a rule of sets alone never matches every destination.
func TestSets(t *testing.T) {
	lan := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("192.168.0.0/16")}
	sets := Sets{"lan": lan, "vpn": {netip.MustParsePrefix("11.0.0.0/8")}}
	if err := sets.Check(); err != nil {
		t.Fatalf("Check: %v", err)
	}
	for _, test := range []struct {
		sets Sets
		want string
	}{
		{Sets{"": lan}, `the set "" cannot be defined: the name "" is not made of lower-case letters`},
		{Sets{"1lan": lan}, `the set "1lan" cannot be defined`},
		{Sets{"a.b": lan}, `the set "a.b" cannot be defined`},
		{Sets{Reserved: lan}, `the set "reserved" cannot be defined: the name "reserved" is a word of the rules`},
		{Sets{"Lan": lan}, `the set "Lan" cannot be defined`},
		{Sets{"tcp": lan}, `the set "tcp" cannot be defined: the name "tcp" is a word of the rules`},
		{Sets{"local": lan}, `the set "local" cannot be defined: the name "local" is a word of the rules`},
		{Sets{"empty": nil}, `the set "empty" has no networks`},
		{Sets{"bad": {{}}}, `the set "bad" has invalid Prefix`},
	} {
		if err := test.sets.Check(); err == nil || !strings.Contains(err.Error(), test.want) {
			t.Errorf("Check of %v = %v, want an error with %s", test.sets, err, test.want)
		}
	}

	rules := mustParse(t, "pass->@lan,@reserved", "vpn=tcp->@vpn", "tcp")
	if rules[0].AnyDestination() || rules[1].AnyDestination() {
		t.Fatal("a rule of sets matches every destination")
	}
	if err := Check(rules, sets); err != nil {
		t.Fatalf("Check: %v", err)
	}
	resolved, err := Resolve(rules, sets)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if want := append(slices.Clone(lan), ReservedPrefixes()...); !slices.Equal(resolved[0].Destinations, want) || resolved[0].Sets != nil {
		t.Fatalf("the rule of the sets lan and reserved is resolved to %v, %v, want the networks of both", resolved[0].Destinations, resolved[0].Sets)
	}
	if len(rules[0].Destinations) != 0 {
		t.Fatal("Resolve changed the rules it resolved")
	}
	for _, test := range []struct {
		dst  string
		want Action
	}{
		{"192.168.1.1:443", Pass},
		{"172.16.0.1:443", Pass},
		{"11.1.1.1:443", Capture},
		{"1.2.3.4:443", Capture},
	} {
		if got := Decide(resolved, nil, Traffic{Network: TCP, Dst: netip.MustParseAddrPort(test.dst)}); got != test.want {
			t.Errorf("Decide(%s) = %v, want %v", test.dst, got, test.want)
		}
	}
	// Decide knows the sets of its Sets, and Reserved, without resolving.
	for _, test := range []struct {
		dst  string
		want Action
	}{
		{"192.168.1.1:443", Pass},
		{"11.1.1.1:443", Capture},
	} {
		if got := Decide(rules, sets, Traffic{Network: TCP, Dst: netip.MustParseAddrPort(test.dst)}); got != test.want {
			t.Errorf("Decide(%s) with the sets = %v, want %v", test.dst, got, test.want)
		}
	}
	// Without them only Reserved is known: the rule of the set vpn alone matches nothing, it does not match every destination.
	if got := Decide(rules[1:2], nil, Traffic{Network: TCP, Dst: netip.MustParseAddrPort("1.2.3.4:443")}); got != Pass {
		t.Errorf("Decide of an unknown set = %v, want pass", got)
	}
	if got := Decide(rules, nil, Traffic{Network: TCP, Dst: netip.MustParseAddrPort("172.16.0.1:443")}); got != Pass {
		t.Errorf("Decide of the reserved set = %v, want pass", got)
	}
	if got := Decide(rules, nil, Traffic{Network: TCP, Dst: netip.MustParseAddrPort("192.168.1.1:443")}); got != Pass {
		t.Errorf("Decide of a set inside the reserved one = %v, want pass", got)
	}

	for _, test := range []struct {
		rules []string
		sets  Sets
		want  string
	}{
		{[]string{"tcp->@wan"}, sets, `rule 1 "tcp->@wan": no set is named ["wan"]`},
		{[]string{"pass->@lan", "tcp->10.1.0.0/16"}, sets, `rule 2 "tcp->10.1.0.0/16" is never reached, rule 1 "pass->@lan" before it`},
		{[]string{"tcp->@lan"}, Sets{"lan": nil}, `the set "lan" has no networks`},
	} {
		if err := Check(mustParse(t, test.rules...), test.sets); err == nil || !strings.Contains(err.Error(), test.want) {
			t.Errorf("Check(%q) = %v, want an error with %s", test.rules, err, test.want)
		}
	}
}
