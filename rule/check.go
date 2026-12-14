package rule

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/wzshiming/netflow/netset"
)

// Check reports why the rules cannot be installed with sets: sets that are invalid, a rule that is invalid or names a set sets does not have, one that is never reached because an earlier rule matches all of its traffic, such as tcp->443 after tcp, or rules that capture nothing.
func Check(rules []Rule, sets Sets) error {
	if err := sets.Check(); err != nil {
		return err
	}
	for i, r := range rules {
		if err := r.check(); err != nil {
			return fmt.Errorf("rule %d: %w", i+1, err)
		}
	}
	resolved, err := Resolve(rules, sets)
	if err != nil {
		return err
	}
	for i, r := range resolved {
		for j, earlier := range resolved[:i] {
			if earlier.covers(r) {
				r, earlier = rules[i], rules[j]
				return fmt.Errorf("rule %d %q is never reached, rule %d %q before it matches all of its traffic", i+1, r, j+1, earlier)
			}
		}
	}
	if !slices.ContainsFunc(rules, func(r Rule) bool { return r.Action.Captures() }) {
		return errors.New("no rule captures or rejects any traffic")
	}
	return nil
}

// check reports why r is invalid.
func (r Rule) check() error {
	if r.Action != Capture && r.Action != Pass && r.Action != Reject {
		return fmt.Errorf("the action %d is none of capture, pass and reject", r.Action)
	}
	if r.Network != AnyNetwork && r.Network != TCP && r.Network != UDP {
		return fmt.Errorf("the network %q is neither %q nor %q", r.Network, TCP, UDP)
	}
	if err := r.checkProtocol(); err != nil {
		return err
	}
	if err := r.checkDomains(); err != nil {
		return err
	}
	for _, d := range r.Domains {
		if err := CheckDomain(d); err != nil {
			return fmt.Errorf("the domain %w", err)
		}
	}
	for _, p := range r.Ports {
		if p.First == 0 || !p.IsValid() {
			return fmt.Errorf("the ports %d-%d are no range of ports from 1 to 65535", p.First, p.Last)
		}
	}
	for _, p := range r.SourcePorts {
		if p.First == 0 || !p.IsValid() {
			return fmt.Errorf("the source ports %d-%d are no range of ports from 1 to 65535", p.First, p.Last)
		}
	}
	for _, p := range r.Destinations {
		if !p.IsValid() {
			return fmt.Errorf("the destination %s is no network", p)
		}
	}
	for _, p := range r.Sources {
		if !p.IsValid() {
			return fmt.Errorf("the source %s is no network", p)
		}
	}
	for _, name := range slices.Concat(r.Sets, r.SourceSets) {
		if err := CheckName(name); err != nil && name != Reserved {
			return fmt.Errorf("the set %q: %w", name, err)
		}
	}
	return r.checkName()
}

// checkName reports why the Name of r is not one.
func (r Rule) checkName() error {
	if r.Name == "" {
		return nil
	}
	if r.Action != Capture {
		return fmt.Errorf("the name %q is of a %s rule, which hands no flow over", r.Name, r.Action)
	}
	return CheckName(r.Name)
}

// CheckName reports why name is not the name of a rule or of a set: a name is made of lower-case letters, digits, "-" and "_", and starts with a letter, as the words of the rules are, and is none of those words, pass, capture, reject, tcp, udp, the protocols, local and reserved, which it would read as.
func CheckName(name string) error {
	if !isName(name) {
		return fmt.Errorf("the name %q is not made of lower-case letters, digits, \"-\" and \"_\", starting with a letter%s", name, lowerHint(name))
	}
	if isWord(name) {
		return fmt.Errorf("the name %q is a word of the rules", name)
	}
	return nil
}

// isName reports whether s is written as a name, see CheckName, or as a word of the rules.
func isName(s string) bool {
	return s != "" && 'a' <= s[0] && s[0] <= 'z' && !strings.ContainsFunc(s, func(c rune) bool {
		return !('a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '-' || c == '_')
	})
}

// isWord reports whether s is a word of the rules.
func isWord(s string) bool {
	switch s {
	case Pass.String(), Capture.String(), Reject.String(), string(TCP), string(UDP), Local, Reserved:
		return true
	}
	return isProtocol(s)
}

// lowerHint is what an error about s adds when s, in lower case, is a word or a name of the rules: they are in lower case. Empty otherwise.
func lowerHint(s string) string {
	if lower := strings.ToLower(s); lower != s && isName(lower) {
		return fmt.Sprintf(": the words and the names of the rules are in lower case, %q", lower)
	}
	return ""
}

// covers reports whether r matches all the traffic that later matches, which is then never reached; both are resolved, see Resolve. It only reports what it is sure of: destinations of both families that cover all of them together are not taken for every destination.
func (r Rule) covers(later Rule) bool {
	if r.Network != AnyNetwork && r.Network != later.Network {
		return false
	}
	if !portsCover(r.Ports, later.Ports) || !portsCover(r.SourcePorts, later.SourcePorts) {
		return false
	}
	if len(r.Sources) != 0 && (len(later.Sources) == 0 || !networksCover(r.Sources, later.Sources)) {
		return false
	}
	if !protocolMatches(r.Protocol, later.Protocol) {
		return false
	}
	if r.AnyDestination() {
		return true
	}
	if later.AnyDestination() || (later.Local && !r.Local) || !domainsCover(r.Domains, later.Domains) {
		return false
	}
	return networksCover(r.Destinations, later.Destinations)
}

// portsCover reports whether ports hold every port of later, empty ports holding every port.
func portsCover(ports, later []PortRange) bool {
	return len(ports) == 0 || len(later) != 0 && netset.PortsOf(later...).Difference(netset.PortsOf(ports...)).IsEmpty()
}

// networksCover reports whether networks hold every address of later.
func networksCover(networks, later []netip.Prefix) bool {
	set, _ := destinationSet(networks)
	laterSet, whole := destinationSet(later)
	return whole && laterSet.Difference(set).IsEmpty()
}
