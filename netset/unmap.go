package netset

import "net/netip"

// UnmapPrefix returns p with the IPv4 addresses mapped into IPv6 taken for
// IPv4, as [netip.Addr.Unmap] takes an address: an IPv4-mapped network such as
// ::ffff:192.0.2.0/120 is the IPv4 network 192.0.2.0/24, and any other network
// is itself. It reports false for a network of IPv4-mapped addresses that
// holds more than them, shorter than /96, which is no IPv4 network.
func UnmapPrefix(p netip.Prefix) (netip.Prefix, bool) {
	if !p.Addr().Is4In6() {
		return p, true
	}
	if p.Bits() < 96 {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96), true
}
