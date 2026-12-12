package netset

import "net/netip"

// Families returns the set of the whole of each family that has an address in
// addresses: 0.0.0.0/0, ::/0 or both. An IPv4-mapped
// IPv6 address counts as IPv6, and an invalid prefix as neither.
func Families(addresses []netip.Prefix) Prefixes {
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
	return Prefixes{set}
}
