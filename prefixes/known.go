package prefixes

import "net/netip"

// Families returns, for each family that has an address in addresses, the
// prefix of the whole family, 0.0.0.0/0 or ::/0, IPv4 first. An IPv4-mapped
// IPv6 address counts as IPv6, and an invalid prefix as neither.
func Families(addresses []netip.Prefix) []netip.Prefix {
	var has4, has6 bool
	for _, p := range addresses {
		switch {
		case !p.IsValid():
		case p.Addr().Is4():
			has4 = true
		default:
			has6 = true
		}
	}
	var set []netip.Prefix
	if has4 {
		set = append(set, netip.PrefixFrom(netip.IPv4Unspecified(), 0))
	}
	if has6 {
		set = append(set, netip.PrefixFrom(netip.IPv6Unspecified(), 0))
	}
	return set
}

// Reserved returns the blocks of addresses reserved by the IANA, which are
// not routable on the Internet: the private and shared networks, loopback,
// link-local, documentation, benchmarking, multicast and the rest of
// https://en.wikipedia.org/wiki/Reserved_IP_addresses, IPv4 first.
//
// The NAT64 prefixes are not among them: an IPv6-only network reaches the
// IPv4 Internet through them, so their traffic is traffic to the Internet.
// Each call returns a slice of its own.
func Reserved() []netip.Prefix {
	return mustParse(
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

// NotRouted returns the blocks of addresses that are no host's to reach
// through a route, IPv4 first: loopback, link-local and multicast, with the
// reserved 240.0.0.0/4 and the limited broadcast address, and in IPv6 the
// unspecified, loopback, IPv4-compatible and IPv4-mapped addresses of ::/8.
//
// They are whole blocks, so that carving them out of a family leaves few
// prefixes; [NAT64] names the destinations within ::/8 that are routed all
// the same. Each call returns a slice of its own.
func NotRouted() []netip.Prefix {
	return mustParse(
		"127.0.0.0/8",
		"169.254.0.0/16",
		"224.0.0.0/3",
		"::/8",
		"fe80::/10",
		"ff00::/8",
	)
}

// NAT64 returns the NAT64 prefixes of RFC 6052 and RFC 8215, through which
// an IPv6-only network reaches the IPv4 Internet. Each call returns a slice
// of its own.
func NAT64() []netip.Prefix {
	return mustParse(
		"64:ff9b::/96",
		"64:ff9b:1::/48",
	)
}

func mustParse(s ...string) []netip.Prefix {
	ps := make([]netip.Prefix, len(s))
	for i, s := range s {
		ps[i] = netip.MustParsePrefix(s)
	}
	return ps
}
