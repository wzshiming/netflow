package flags_test

import (
	"flag"
	"io"
	"strings"
	"testing"

	"github.com/wzshiming/netflow/flags"
	"github.com/wzshiming/netflow/relay"
	"github.com/wzshiming/netflow/rule"
)

func TestCheckDNS(t *testing.T) {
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
	for _, test := range []struct {
		args  []string
		rules []rule.Rule
		want  string
	}{
		{nil, parse("tcp"), ""},
		{[]string{"-dns=1.1.1.1:53"}, parse("udp->53", "tcp"), ""},
		{[]string{"-dns=1.1.1.1:53"}, parse("udp"), ""},
		{[]string{"-dns=1.1.1.1:53", "-dns-idle=1s"}, parse("tcp"), "-dns, -dns-idle apply to the DNS queries the rules capture, and no rule captures those over UDP: add -rule 'udp->53' before the others, such as -rule 'udp->53' -rule default"},
		{[]string{"-dns=1.1.1.1:53"}, parse("reject:udp->53", "tcp"), "no rule captures those over UDP"},
		{[]string{"-dns=1.1.1.1:53"}, parse("udp->443"), "no rule captures those over UDP"},
	} {
		fs := flag.NewFlagSet("test", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		var c relay.Config
		flags.Relay(fs, &c)
		if err := fs.Parse(test.args); err != nil {
			t.Fatal(err)
		}
		err := flags.CheckDNS(fs, test.rules, "-rule 'udp->53' -rule default")
		if test.want == "" && err != nil || test.want != "" && (err == nil || !strings.Contains(err.Error(), test.want)) {
			t.Errorf("CheckDNS(%q, %v) = %v, want %q", test.args, test.rules, err, test.want)
		}
	}
}
