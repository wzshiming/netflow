package rule

import "net/netip"

// ReservedPrefixes returns the networks of the set Reserved: the blocks of addresses reserved by the IANA, which are not routable on the Internet,
// the private and shared networks, loopback, link-local, documentation, benchmarking, multicast and the rest of https://en.wikipedia.org/wiki/Reserved_IP_addresses, IPv4 first.
//
// The NAT64 prefixes are not among them: an IPv6-only network reaches the IPv4 Internet through them, so their traffic is traffic to the Internet.
// Each call returns a slice of its own.
func ReservedPrefixes() []netip.Prefix {
	return mustParsePrefixes(
		"0.0.0.0/8",
		"10.0.0.0/8",
		"100.64.0.0/10",
		"127.0.0.0/8",
		"169.254.0.0/16",
		"172.16.0.0/12",
		"192.0.2.0/24",
		"192.88.99.0/24",
		"192.168.0.0/16",
		"198.18.0.0/15",
		"198.51.100.0/24",
		"203.0.113.0/24",
		"224.0.0.0/4",
		"240.0.0.0/4",
		"255.255.255.255/32",

		"::/128",
		"::1/128",
		"100::/64",
		"2001:db8::/32",
		"fc00::/7",
		"fe80::/10",
		"ff00::/8",
	)
}

func mustParsePrefixes(s ...string) []netip.Prefix {
	ps := make([]netip.Prefix, len(s))
	for i, s := range s {
		ps[i] = netip.MustParsePrefix(s)
	}
	return ps
}

// unmap returns p with the IPv4 addresses mapped into IPv6 taken for IPv4: an IPv4-mapped network such as ::ffff:192.0.2.0/120 is the IPv4 network 192.0.2.0/24, any other network is itself. It reports false for a network of IPv4-mapped addresses that holds more than them, which is no IPv4 network.
func unmap(p netip.Prefix) (netip.Prefix, bool) {
	if !p.Addr().Is4In6() {
		return p, true
	}
	if p.Bits() < 96 {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96), true
}
