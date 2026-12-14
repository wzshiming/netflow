package rule

import (
	"context"
	"net/netip"
	"strings"
	"testing"
)

// port returns the range of port alone.
func port(p uint16) PortRange {
	return PortRange{First: p, Last: p}
}

// TestDecide checks that the rules are evaluated in order, the first that matches deciding, and that Local matches the addresses the caller tells are those of the machine.
func TestDecide(t *testing.T) {
	rules := []Rule{
		{Network: UDP, Ports: []PortRange{port(53)}},
		{Network: UDP, Ports: []PortRange{port(443)}, Action: Reject},
		{Destinations: []netip.Prefix{netip.MustParsePrefix("10.1.0.0/16")}},
		{Destinations: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("::ffff:192.0.2.0/120")}, Action: Pass},
		{Network: TCP, Ports: []PortRange{port(8080)}, Local: true},
		{Local: true, Action: Pass},
		{Network: UDP, Ports: []PortRange{{First: 67, Last: 68}, {First: 137, Last: 138}, port(1900), port(5353)}, Action: Pass},
		{Network: TCP, Ports: []PortRange{port(22)}, Action: Pass},
		{Network: TCP},
		{Network: UDP},
	}
	if err := Check(rules, nil); err != nil {
		t.Fatalf("Check: %v", err)
	}
	for _, test := range []struct {
		network Network
		dst     string
		local   bool
		want    Action
	}{
		{TCP, "1.2.3.4:443", false, Capture},
		{TCP, "1.2.3.4:22", false, Pass},
		{UDP, "1.2.3.4:443", false, Reject},
		{UDP, "1.2.3.4:444", false, Capture},
		{UDP, "1.2.3.4:5353", false, Pass},
		{UDP, "1.2.3.4:53", false, Capture},
		{TCP, "10.0.0.1:443", false, Pass},
		{UDP, "10.0.0.1:443", false, Reject},
		{UDP, "10.0.0.1:444", false, Pass},
		{UDP, "10.0.0.1:53", false, Capture},
		{TCP, "10.1.0.1:22", false, Capture},
		{TCP, "192.0.2.1:443", false, Pass},
		{TCP, "[::ffff:10.0.0.1]:443", false, Pass},
		{TCP, "192.168.1.5:8080", true, Capture},
		{TCP, "192.168.1.5:443", true, Pass},
		{TCP, "192.168.1.5:443", false, Capture},
		{UDP, "192.168.1.5:53", true, Capture},
		{"icmp", "1.2.3.4:0", false, Pass},
	} {
		traffic := Traffic{Network: test.network, Dst: netip.MustParseAddrPort(test.dst), Local: test.local}
		if got := Decide(rules, nil, traffic); got != test.want {
			t.Errorf("Decide(%+v) = %v, want %v", traffic, got, test.want)
		}
	}
	if got := Decide(nil, nil, Traffic{Network: TCP, Dst: netip.MustParseAddrPort("1.2.3.4:443")}); got != Pass {
		t.Errorf("no rules decide %v, want pass", got)
	}
}

// TestDecideSources checks that a rule of sources and of source ports matches the traffic from one of its sources and from one of its source ports alone, and none whose source is not known.
func TestDecideSources(t *testing.T) {
	rules := []Rule{
		{Network: TCP, Sources: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}, SourcePorts: []PortRange{{First: 5000, Last: 5999}}, Action: Pass},
		{Network: TCP, SourceSets: []string{"lan"}, Ports: []PortRange{port(22)}, Action: Pass},
		{Network: UDP, SourcePorts: []PortRange{port(68)}, Action: Pass},
		{Network: UDP, SourceSets: []string{Reserved}, Ports: []PortRange{port(53)}},
		{Network: UDP, Ports: []PortRange{port(53)}, Action: Pass},
		{},
	}
	sets := Sets{"lan": {netip.MustParsePrefix("10.0.0.0/8")}}
	if err := Check(rules, sets); err != nil {
		t.Fatalf("Check: %v", err)
	}
	for _, test := range []struct {
		network  Network
		src, dst string
		want     Action
	}{
		{TCP, "192.168.1.2:5000", "1.2.3.4:443", Pass},
		{TCP, "[::ffff:192.168.1.2]:5999", "1.2.3.4:443", Pass},
		{TCP, "192.168.1.2:6000", "1.2.3.4:443", Capture},
		{TCP, "192.168.2.2:5000", "1.2.3.4:443", Capture},
		{TCP, "10.1.2.3:40000", "1.2.3.4:22", Pass},
		{TCP, "10.1.2.3:40000", "1.2.3.4:23", Capture},
		{TCP, "8.8.4.4:40000", "1.2.3.4:22", Capture},
		{UDP, "8.8.4.4:68", "1.2.3.4:67", Pass},
		{UDP, "192.168.1.2:40000", "1.2.3.4:53", Capture},
		{UDP, "8.8.4.4:40000", "1.2.3.4:53", Pass},
		{TCP, "", "1.2.3.4:22", Capture},
		{UDP, "", "1.2.3.4:53", Pass},
	} {
		traffic := Traffic{Network: test.network, Dst: netip.MustParseAddrPort(test.dst)}
		if test.src != "" {
			traffic.Src = netip.MustParseAddrPort(test.src)
		}
		if got := Decide(rules, sets, traffic); got != test.want {
			t.Errorf("Decide(%+v) = %v, want %v", traffic, got, test.want)
		}
		m := NewMatcher(rules, sets)
		got := Pass
		if r, ok := m.First(traffic); ok {
			got = r.Action
		}
		if got != test.want {
			t.Errorf("Matcher.First(%+v) = %v, want %v", traffic, got, test.want)
		}
	}
	for _, r := range []Rule{{Sources: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}}, {SourcePorts: []PortRange{{First: 1, Last: 65535}}}} {
		if got := Decide([]Rule{r}, nil, Traffic{Network: TCP, Dst: netip.MustParseAddrPort("1.2.3.4:443")}); got != Pass {
			t.Errorf("%q decides %v for traffic of no known source, want pass", r, got)
		}
	}
}

// TestNameOf checks that the name a ctx carries is the one it was given, and none without one.
func TestNameOf(t *testing.T) {
	ctx := context.Background()
	if got := NameOf(ctx); got != "" {
		t.Errorf("NameOf a ctx without a name = %q", got)
	}
	if got := NameOf(WithName(ctx, "office")); got != "office" {
		t.Errorf("NameOf = %q, want office", got)
	}
	if err := Check([]Rule{{Network: TCP, Name: "x"}, {Action: Pass, Name: "y"}}, nil); err == nil || !strings.Contains(err.Error(), "rule 2") {
		t.Errorf("Check of a named pass rule = %v, want it refused", err)
	}
	if err := Check([]Rule{{Network: UDP, Ports: []PortRange{port(443)}, Action: Reject}}, nil); err != nil {
		t.Errorf("Check of rules that only reject = %v, want them accepted", err)
	}
	if err := Check([]Rule{{Action: Pass}}, nil); err == nil || !strings.Contains(err.Error(), "no rule captures or rejects any traffic") {
		t.Errorf("Check of rules that only pass = %v, want them refused", err)
	}
	if err := Check([]Rule{{Network: TCP, Action: 3}}, nil); err == nil || !strings.Contains(err.Error(), "the action 3 is none of capture, pass and reject") {
		t.Errorf("Check of an unknown action = %v, want it refused", err)
	}
}

// mustParse returns the rules of texts, see Parse, and fails t when one is no rule.
func mustParse(t testing.TB, texts ...string) []Rule {
	t.Helper()
	rules := make([]Rule, len(texts))
	for i, text := range texts {
		r, err := Parse(text)
		if err != nil {
			t.Fatalf("Parse(%q): %v", text, err)
		}
		rules[i] = r
	}
	return rules
}

// defaultRulesText returns the default rules of tproxy, in the form Parse reads.
func defaultRulesText(*testing.T) []string {
	return []string{"pass->@reserved,@local", "pass:udp->67..68,137..138,1900,5353", "tcp"}
}
