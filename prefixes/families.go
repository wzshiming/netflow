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
