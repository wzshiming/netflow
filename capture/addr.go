package capture

import (
	"net"
	"net/netip"

	"github.com/wzshiming/netflow/internal/addrport"
)

// Unmap returns addr with an IPv4-mapped IPv6 address as the IPv4 address it
// is, so that one address names one flow whichever way a socket wrote it.
func Unmap(addr netip.AddrPort) netip.AddrPort {
	return addrport.Unmap(addr)
}

// AddrPortOf returns addr, unmapped, as an AddrPort: the zero AddrPort for nil
// or an address that is no IP address and port.
func AddrPortOf(addr net.Addr) netip.AddrPort {
	switch addr := addr.(type) {
	case *net.TCPAddr:
		return Unmap(addr.AddrPort())
	case *net.UDPAddr:
		return Unmap(addr.AddrPort())
	case nil:
		return netip.AddrPort{}
	}
	ap, err := netip.ParseAddrPort(addr.String())
	if err != nil {
		return netip.AddrPort{}
	}
	return Unmap(ap)
}
