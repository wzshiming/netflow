package rule

import (
	"fmt"
	"maps"
	"net/netip"
	"slices"
)

// Reserved is the set every Sets has: the blocks of addresses reserved by the IANA, such as 10.0.0.0/8, 127.0.0.0/8, 192.168.0.0/16, fc00::/7 and fe80::/10.
const Reserved = "reserved"

// Sets are named sets of networks, which the rules match the destinations of by their names, as "tcp->@lan" does the set lan, and the sources, as "tcp<-@lan" does.
//
// A name is a name of the rules, see CheckName: Reserved is a set of every Sets, which no Sets can name again, and "local" is the name of Rule.Local, "@local".
type Sets map[string][]netip.Prefix

// Check reports why s cannot be the sets of rules: a name that is not one, see CheckName, Reserved and "local" among them, a set without networks, which would make the rules that name it alone match every destination, or a network that is not one, such as one of IPv4-mapped addresses and more, which matches no traffic.
func (s Sets) Check() error {
	for _, name := range slices.Sorted(maps.Keys(s)) {
		if err := CheckName(name); err != nil {
			return fmt.Errorf("the set %q cannot be defined: %w", name, err)
		}
		if len(s[name]) == 0 {
			return fmt.Errorf("the set %q has no networks", name)
		}
		for _, p := range s[name] {
			if !p.IsValid() {
				return fmt.Errorf("the set %q has %s, which is no network", name, p)
			}
			if _, ok := unmap(p); !ok {
				return fmt.Errorf("the set %q has %s, IPv4-mapped addresses and more, which is no network of a rule: an IPv4-mapped network is /96 or longer", name, p)
			}
		}
	}
	return nil
}

// Resolve returns the rules with the networks of the sets they name among their Destinations, and no Sets: the sets of sets, and Reserved. It fails on a set sets does not have.
func Resolve(rules []Rule, sets Sets) ([]Rule, error) {
	resolved := make([]Rule, len(rules))
	for i, r := range rules {
		var err error
		if resolved[i], err = resolve(r, sets); err != nil {
			return nil, fmt.Errorf("rule %d %q: %w", i+1, r, err)
		}
	}
	return resolved, nil
}

// resolve is Resolve of one rule: the networks of its Sets go among its Destinations, and those of its SourceSets among its Sources. The networks of a set sets does not have are left out, and the error says so.
func resolve(r Rule, sets Sets) (Rule, error) {
	var missing []string
	r.Destinations, missing = resolveSets(r.Destinations, r.Sets, sets, missing)
	r.Sources, missing = resolveSets(r.Sources, r.SourceSets, sets, missing)
	r.Sets, r.SourceSets = nil, nil
	if len(missing) != 0 {
		return r, fmt.Errorf("no set is named %q", missing)
	}
	return r, nil
}

// resolveSets returns networks with those of the sets named, of sets and Reserved, after them, and missing with the names sets does not have after it.
func resolveSets(networks []netip.Prefix, names []string, sets Sets, missing []string) ([]netip.Prefix, []string) {
	if len(names) == 0 {
		return networks, missing
	}
	networks = slices.Clone(networks)
	for _, name := range names {
		if name == Reserved {
			networks = append(networks, reservedPrefixes...)
			continue
		}
		set, ok := sets[name]
		if !ok {
			missing = append(missing, name)
			continue
		}
		networks = append(networks, set...)
	}
	return networks, missing
}
