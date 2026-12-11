// Package addrport provides what the packages share of handling a netip.AddrPort.
package addrport

import "net/netip"

// Unmap returns ap with an IPv4-mapped IPv6 address as IPv4, and the port kept.
func Unmap(ap netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
}
