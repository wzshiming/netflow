// Package addrport provides what the packages share of handling a netip.AddrPort.
package addrport

import (
	"net"
	"net/netip"
)

// Unmap returns ap with an IPv4-mapped IPv6 address as IPv4, and the port kept.
func Unmap(ap netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
}

// Of returns addr, unmapped, as an AddrPort: the zero AddrPort for nil or an
// address that is no IP address and port. The addresses of package net are
// read as they are, without the String each would otherwise pay for.
func Of(addr net.Addr) netip.AddrPort {
	switch addr := addr.(type) {
	case nil:
		return netip.AddrPort{}
	case *net.TCPAddr:
		return Unmap(addr.AddrPort())
	case *net.UDPAddr:
		return Unmap(addr.AddrPort())
	}
	ap, err := netip.ParseAddrPort(addr.String())
	if err != nil {
		return netip.AddrPort{}
	}
	return Unmap(ap)
}

// UnmapPrefix returns p with the IPv4 addresses mapped into IPv6 taken for
// IPv4: an IPv4-mapped network such as ::ffff:192.0.2.0/120 is the IPv4
// network 192.0.2.0/24, any other network is itself. It reports false for a
// network of IPv4-mapped addresses that holds more than them, shorter than
// /96, which is no IPv4 network.
func UnmapPrefix(p netip.Prefix) (netip.Prefix, bool) {
	if !p.Addr().Is4In6() {
		return p, true
	}
	if p.Bits() < 96 {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96), true
}
