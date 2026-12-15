// Package addrport provides what the packages share of handling a netip.AddrPort.
//
// It is a copy of the package of the same name internal to netflow: this module
// may import no internal package of netflow, which keeps no compatibility
// with the netflow this module requires.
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

// addrPortReader is a conn of package netflow that reads the address of a
// datagram as an AddrPort, without the *net.UDPAddr of ReadFrom.
//
// The method is not ReadFromUDPAddrPort, which a conn embedding a *net.UDPConn
// to change its ReadFrom has as well: that conn is read with its ReadFrom.
type addrPortReader interface {
	ReadFromAddrPort(b []byte) (int, netip.AddrPort, error)
}

// addrPortWriter is a conn of package netflow that writes a datagram to an
// AddrPort, without the *net.UDPAddr of WriteTo, see addrPortReader.
type addrPortWriter interface {
	WriteToAddrPort(b []byte, addr netip.AddrPort) (int, error)
}

// ReadFrom reads a datagram from pc with its ReadFromAddrPort, the method by
// which the conns of package netflow read the address as an AddrPort; with
// ReadFromUDPAddrPort if pc is a *net.UDPConn; else with its ReadFrom, whose
// address it reads as [Of] does, but without unmapping that of a *net.UDPAddr.
func ReadFrom(pc net.PacketConn, b []byte) (int, netip.AddrPort, error) {
	switch pc := pc.(type) {
	case addrPortReader:
		return pc.ReadFromAddrPort(b)
	case *net.UDPConn:
		return pc.ReadFromUDPAddrPort(b)
	}
	n, addr, err := pc.ReadFrom(b)
	if a, ok := addr.(*net.UDPAddr); ok {
		return n, a.AddrPort(), err
	}
	return n, Of(addr), err
}

// WriteTo writes b to addr with the WriteToAddrPort of pc, see [ReadFrom];
// with WriteToUDPAddrPort if pc is a *net.UDPConn; else with its WriteTo and
// addr as a *net.UDPAddr.
func WriteTo(pc net.PacketConn, b []byte, addr netip.AddrPort) (int, error) {
	switch pc := pc.(type) {
	case addrPortWriter:
		return pc.WriteToAddrPort(b, addr)
	case *net.UDPConn:
		return pc.WriteToUDPAddrPort(b, addr)
	}
	return pc.WriteTo(b, net.UDPAddrFromAddrPort(addr))
}
