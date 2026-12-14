package flags_test

import (
	"flag"
	"io"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/wzshiming/netflow/flags"
	"github.com/wzshiming/netflow/rule"
)

func TestSets(t *testing.T) {
	var sets rule.Sets
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	flags.Sets(fs, &sets, "-set office=10.1.0.0/16")
	if err := fs.Parse([]string{"-set", "office=10.1.0.0/16, 192.0.2.7", "-set", "lan=fd00::/8"}); err != nil {
		t.Fatal(err)
	}
	want := rule.Sets{
		"office": {netip.MustParsePrefix("10.1.0.0/16"), netip.MustParsePrefix("192.0.2.7/32")},
		"lan":    {netip.MustParsePrefix("fd00::/8")},
	}
	if len(sets) != len(want) || !slices.Equal(sets["office"], want["office"]) || !slices.Equal(sets["lan"], want["lan"]) {
		t.Errorf("sets = %v, want %v", sets, want)
	}
	if usage := fs.Lookup("set").Usage; !strings.HasSuffix(usage, "such as -set office=10.1.0.0/16") {
		t.Errorf("usage = %q, want it to end with the example", usage)
	}

	for _, value := range []string{"office", "office=10.0.0.0/8", "bad name=10.0.0.0/8", "x=10.0.0.0/33", "reserved=10.0.0.0/8"} {
		before := len(sets)
		if err := fs.Set("set", value); err == nil {
			t.Errorf("-set %q is accepted", value)
		}
		if len(sets) != before {
			t.Errorf("-set %q, refused, changed the sets", value)
		}
	}
}

func TestCheckSets(t *testing.T) {
	parse := func(texts ...string) []rule.Rule {
		var rules []rule.Rule
		for _, text := range texts {
			r, err := rule.Parse(text)
			if err != nil {
				t.Fatal(err)
			}
			rules = append(rules, r)
		}
		return rules
	}
	sets := rule.Sets{"office": {netip.MustParsePrefix("10.1.0.0/16")}, "lan": {netip.MustParsePrefix("192.168.0.0/16")}}
	if err := flags.CheckSets(parse("tcp->@office", "udp<-@lan"), sets); err != nil {
		t.Errorf("CheckSets of sets the destinations and the sources name = %v", err)
	}
	if err := flags.CheckSets(parse("tcp->@office"), sets); err == nil || !strings.Contains(err.Error(), `no rule names the set "lan" of -set`) {
		t.Errorf("CheckSets of a set no rule names = %v", err)
	}
	if err := flags.CheckSets(parse("tcp->@missing"), nil); err != nil {
		t.Errorf("CheckSets of a set the sets have not = %v, want it left to rule.Check", err)
	}
}
