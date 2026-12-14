package flags

import (
	"errors"
	"flag"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"

	"github.com/wzshiming/netflow/rule"
)

// Sets defines on fs the flag -set, repeatable, each of which adds a named set
// of networks to *sets, NAME=DESTINATIONS, which the rules name as @NAME:
// NAME made as the Name of a rule, DESTINATIONS a comma-separated list of
// CIDRs and IPs. A set given twice, or one that rule.Sets.Check refuses, is
// refused. example ends the usage, such as
// "-set office=10.1.0.0/16,192.0.2.7 -rule 'tcp->@office'".
func Sets(fs *flag.FlagSet, sets *rule.Sets, example string) {
	fs.Func("set", "a named set of networks the rules name among their destinations or their sources as @NAME, repeatable: NAME=DESTINATIONS, NAME made as the NAME of a rule, DESTINATIONS a comma-separated list of CIDRs and IPs of IPv4 and IPv6, "+
		"such as "+example, func(value string) error {
		name, list, ok := strings.Cut(value, "=")
		if !ok {
			return errors.New("want NAME=DESTINATIONS")
		}
		if _, ok := (*sets)[name]; ok {
			return fmt.Errorf("the set %q is given twice", name)
		}
		var set []netip.Prefix
		for item := range strings.SplitSeq(list, ",") {
			p, err := rule.ParseNetwork(strings.TrimSpace(item))
			if err != nil {
				return err
			}
			set = append(set, p)
		}
		if err := (rule.Sets{name: set}).Check(); err != nil {
			return err
		}
		if *sets == nil {
			*sets = rule.Sets{}
		}
		(*sets)[name] = set
		return nil
	})
}

// CheckSets reports a set of sets that no rule of rules names, among its
// destinations or its sources: a -set given for nothing, which is surely a
// mistake. The sets the rules name and sets has not are rule.Check's to
// report.
func CheckSets(rules []rule.Rule, sets rule.Sets) error {
	named := map[string]bool{}
	for _, r := range rules {
		for _, name := range slices.Concat(r.Sets, r.SourceSets) {
			named[name] = true
		}
	}
	for _, name := range slices.Sorted(maps.Keys(sets)) {
		if !named[name] {
			return fmt.Errorf("no rule names the set %q of -set", name)
		}
	}
	return nil
}
