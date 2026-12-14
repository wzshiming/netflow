package rule

import (
	"net/netip"

	"github.com/wzshiming/netflow/netset"
)

// everywhere are the addresses of both families.
var everywhere = netset.PrefixesOf(netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0"))

// Routes returns the destinations a capture that takes the traffic by its destination address alone, as the routes of a TUN do, takes for rules, the sets they name those of sets, as Kernel returns the rules of a capture that matches addresses and ports:
// those a rule that captures or rejects may match, but those an earlier rule lets through whatever the traffic to them is. A Handler decides then the flows the routes take, by what else the rules match: their network, ports, sources, protocol and domain.
//
// A rule takes the networks of its Destinations and of its Sets, or every destination when it has none, or Domains, which may be at any address. A rule that lets through all the traffic to its destinations, whatever its network, ports, sources, protocol and domain, as "pass->@reserved" does, keeps them from the routes of the rules after it;
// one that lets through part of it, as "pass:udp->67..68" does, keeps nothing, the Handler lets that traffic through. The traffic no rule matches is let through, so no rule routes it.
// The addresses of the machine, which Local matches, are routed by no route: Local adds nothing.
// A set sets does not have matches nothing, as in Decide.
func Routes(rules []Rule, sets Sets) netset.Prefixes {
	var routed, passed netset.Prefixes
	for _, r := range rules {
		var dsts netset.Prefixes
		if r.AnyDestination() || len(r.Domains) != 0 {
			dsts = everywhere
		} else {
			// A set sets does not have adds nothing.
			r, _ := resolve(r, sets)
			for _, p := range r.Destinations {
				if p, ok := netset.UnmapPrefix(p); ok {
					dsts = dsts.Union(netset.PrefixesOf(p))
				}
			}
		}
		switch {
		case r.Action.Captures():
			routed = routed.Union(dsts.Difference(passed))
		case r.passesAll():
			passed = passed.Union(dsts)
		}
	}
	return routed
}

// passesAll reports whether r lets through all the traffic to its destinations: it lets traffic through and matches it by its destinations alone.
func (r Rule) passesAll() bool {
	return r.Action == Pass && r.Network == AnyNetwork && r.Protocol == AnyProtocol && len(r.Domains) == 0 &&
		len(r.Ports) == 0 && len(r.SourcePorts) == 0 && r.AnySource()
}
