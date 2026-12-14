// Package rule is the model of the rules a capture of a machine's traffic decides by, which tproxy and tun share: what a rule matches, what it does with the traffic, its text, how a list of them decides, and Handler, which serves the flows of a capture as they decide.
package rule

import (
	"context"
	"net/netip"
	"slices"

	"github.com/wzshiming/netflow/netset"
)

// Network is the network of the traffic a Rule matches.
type Network string

const (
	// AnyNetwork matches both TCP and UDP.
	AnyNetwork Network = ""
	TCP        Network = "tcp"
	UDP        Network = "udp"
)

// Networks returns the networks n matches, TCP and UDP for AnyNetwork.
func (n Network) Networks() []Network {
	if n == AnyNetwork {
		return []Network{TCP, UDP}
	}
	return []Network{n}
}

// Matches reports whether n matches the traffic of network, TCP or UDP.
func (n Network) Matches(network Network) bool {
	return n == AnyNetwork || n == network
}

// Action is what a Rule does with the traffic it matches.
type Action int

const (
	// Capture hands the traffic to the handler of the capture.
	Capture Action = iota
	// Pass lets the traffic reach its destination.
	Pass
	// Reject refuses the traffic: the capture refuses the flows instead of handing them to the handler, see Handler.
	Reject
)

func (a Action) String() string {
	switch a {
	case Pass:
		return "pass"
	case Reject:
		return "reject"
	}
	return "capture"
}

// Captures reports whether a takes the traffic it matches from its way, that of Capture and Reject: the capture hands it to the handler, or it is refused.
func (a Action) Captures() bool {
	return a == Capture || a == Reject
}

// PortRange is the range of ports from First to Last, both included, from 1 to 65535.
type PortRange = netset.PortRange

// Rule decides what becomes of the outgoing traffic it matches: the connections or the datagrams of Network to a destination port of Ports, sent to a destination of Destinations or of the Sets it names or, with Local, to an address of the machine itself, from a source port of SourcePorts and from a source of Sources or of the SourceSets it names.
// The rules of a list are evaluated in order, see Decide.
type Rule struct {
	// Action is what becomes of the traffic the rule matches.
	Action Action
	// Network is the network of the traffic the rule matches, that of its Protocol when it has one.
	Network Network
	// Protocol is the protocol of the traffic the rule matches, every protocol without it, see Traffic.Protocol.
	Protocol Protocol
	// Ports are the destination ports of the traffic the rule matches; empty matches every port.
	Ports []PortRange
	// Destinations are the networks of the destinations the rule matches, IPv4 and IPv6 alike; without them, without Sets, without Domains and without Local the rule matches every destination.
	Destinations []netip.Prefix
	// Domains are the domains of the destinations the rule matches as well, see CheckDomain and Traffic.Domain: "*" matches any characters, dots included.
	Domains []string
	// Sets name sets of networks the rule matches the destinations of as well: the sets the rules are decided with, and Reserved. See Sets.
	Sets []string
	// Local matches the traffic to the addresses of the machine itself as well, whatever they are.
	Local bool
	// SourcePorts are the source ports of the traffic the rule matches; empty matches every port.
	SourcePorts []PortRange
	// Sources are the networks of the sources the rule matches, IPv4 and IPv6 alike; without them and without SourceSets the rule matches every source.
	// The traffic of the machine comes from an address of its own: Sources tell apart the traffic of its interfaces, or of its addresses, on a machine that has more than one.
	Sources []netip.Prefix
	// SourceSets name sets of networks the rule matches the sources of as well, as Sets does the destinations. See Sets.
	SourceSets []string
	// Name, of a capture rule, tells the handler which rule captured a flow, as NameOf returns it from the ctx of the flow; empty names none.
	// It is made of lower-case letters, digits, "-" and "_", starting with a letter, see CheckName, and written before the rule and "=", as "office=tcp->10.0.0.0/8".
	Name string
}

// Traffic is the traffic a Rule is matched against.
type Traffic struct {
	// Network is TCP or UDP.
	Network Network
	// Dst is the destination of the traffic.
	Dst netip.AddrPort
	// Src is the source of the traffic. A rule of Sources matches no traffic whose Src has no valid address, and a rule of SourcePorts none whose Src has port 0.
	Src netip.AddrPort
	// Local tells whether Dst is an address of the machine itself, which Rule.Local matches: the machine knows its addresses, a Rule does not.
	Local bool
	// Domain is the domain the client asked for, in lower case without a trailing dot, which Rule.Domains match: the server name of TLS or QUIC, or the Host of HTTP; empty when it is not known.
	Domain string
	// Protocol is the protocol of the traffic, which Rule.Protocol matches: Unknown when the capture read it and told none, AnyProtocol when it did not read it.
	Protocol Protocol
}

// Matches reports whether r matches t. The Sets of r other than Reserved are not known to it: they match nothing, see Resolve and Decide.
func (r Rule) Matches(t Traffic) bool {
	return r.matches(t, nil)
}

// matches is Matches with the sets of sets known: those it does not have match nothing. It merges nothing and allocates nothing, the prefixes are tried one by one: a list of rules matched many times is a Matcher.
func (r Rule) matches(t Traffic, sets Sets) bool {
	if !r.Network.Matches(t.Network) || !matchesPort(r.Ports, t.Dst.Port()) || !matchesPort(r.SourcePorts, t.Src.Port()) {
		return false
	}
	if !r.AnySource() && !inNetworks(r.Sources, r.SourceSets, sets, t.Src.Addr().Unmap()) {
		return false
	}
	if !protocolMatches(r.Protocol, t.Protocol) {
		return false
	}
	if r.AnyDestination() || (r.Local && t.Local) || matchesDomains(r.Domains, t.Domain) {
		return true
	}
	return inNetworks(r.Destinations, r.Sets, sets, t.Dst.Addr().Unmap())
}

// inNetworks reports whether addr, which is unmapped, is in one of networks or of the sets named, those of sets and Reserved.
func inNetworks(networks []netip.Prefix, names []string, sets Sets, addr netip.Addr) bool {
	if containsAddr(networks, addr) {
		return true
	}
	for _, name := range names {
		set := sets[name]
		if name == Reserved {
			set = reservedPrefixes
		}
		if containsAddr(set, addr) {
			return true
		}
	}
	return false
}

// matchesPort reports whether port is one of ports, every port when there is none.
func matchesPort(ports []PortRange, port uint16) bool {
	return len(ports) == 0 || slices.ContainsFunc(ports, func(p PortRange) bool { return p.Contains(port) })
}

// containsAddr reports whether addr, which is unmapped, is in one of dsts, those of IPv4 mapped into IPv6 taken for IPv4, as destinationSet takes them: a prefix that set leaves out holds nothing.
func containsAddr(dsts []netip.Prefix, addr netip.Addr) bool {
	for _, p := range dsts {
		if p, ok := unmap(p); ok && p.Contains(addr) {
			return true
		}
	}
	return false
}

// reservedPrefixes are the networks of Reserved, parsed once; they are only read.
var reservedPrefixes = ReservedPrefixes()

// destinationSet returns the set of the addresses of dsts, those of IPv4 mapped into IPv6 taken for IPv4, and whether it holds every prefix of dsts: a prefix of mapped addresses shorter than /96, which is not all IPv4, and an invalid one are left out of it.
func destinationSet(dsts []netip.Prefix) (netset.Prefixes, bool) {
	unmapped := make([]netip.Prefix, 0, len(dsts))
	whole := true
	for _, p := range dsts {
		if p, ok := unmap(p); ok && p.IsValid() {
			unmapped = append(unmapped, p)
		} else {
			whole = false
		}
	}
	return netset.PrefixesOf(unmapped...), whole
}

// AnyDestination reports whether r matches the traffic to every destination: it has no Destinations, no Sets, no Domains and no Local.
func (r Rule) AnyDestination() bool {
	return len(r.Destinations) == 0 && len(r.Sets) == 0 && len(r.Domains) == 0 && !r.Local
}

// AnySource reports whether r matches the traffic from every source address: it has no Sources and no SourceSets.
func (r Rule) AnySource() bool {
	return len(r.Sources) == 0 && len(r.SourceSets) == 0
}

// Local is the name of the addresses of the machine itself among the destinations of a rule, "@local", which Rule.Local matches; no set is named so.
const Local = "local"

// Decide returns what the rules do with t, the sets they name those of sets: the Action of the first rule that matches it, Pass when none does. A set sets does not have matches nothing.
func Decide(rules []Rule, sets Sets, t Traffic) Action {
	for _, r := range rules {
		if r.matches(t, sets) {
			return r.Action
		}
	}
	return Pass
}

type nameKey struct{}

// WithName returns ctx carrying the Name of the rule that captured its flow.
func WithName(ctx context.Context, name string) context.Context {
	return context.WithValue(ctx, nameKey{}, name)
}

// NameOf returns the Name of the rule that captured the flow of ctx, empty when it has none.
func NameOf(ctx context.Context) string {
	name, _ := ctx.Value(nameKey{}).(string)
	return name
}
