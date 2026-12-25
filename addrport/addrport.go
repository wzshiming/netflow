// Package addrport reads and writes the address of a datagram as a netip.AddrPort, with IPv4-mapped IPv6 addresses as IPv4.
package addrport

import (
	"errors"
	"net"
	"net/netip"
	"runtime"
	"syscall"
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

// ErrWouldBlock is the error of a [TryWriteTo] that sent nothing, as it would
// have waited: the datagram is to be written with [WriteTo].
var ErrWouldBlock = errors.New("the write would block")

// TryWriteTo writes b to addr with [WriteTo] if the socket pc writes to has room
// for a datagram, and else fails with [ErrWouldBlock], for a caller that others
// wait for. It finds the socket below what wraps it by the methods
//
//	NetPacketConn() net.PacketConn
//	RelayConn() net.Conn
//
// the first of which a wrapper has that passes on each datagram it writes, in
// whatever form, to the conn it returns, or returns nil for if there is none.
// It fails with [errors.ErrUnsupported] where it finds no socket, or cannot
// tell, as on Windows: no other datagram of pc is written so either.
//
// A conn whose write waits for more than its socket, as for a name to be looked
// up, has a method TryWriteToAddrPort, of the signature of WriteToAddrPort,
// which is called in place of that and passes on what it need not wait for with
// TryWriteTo.
func TryWriteTo(pc net.PacketConn, b []byte, addr netip.AddrPort) (int, error) {
	if pc, ok := pc.(interface {
		TryWriteToAddrPort(b []byte, addr netip.AddrPort) (int, error)
	}); ok {
		return pc.TryWriteToAddrPort(b, addr)
	}
	socket := socketOf(pc)
	if socket == nil {
		return 0, errors.ErrUnsupported
	}
	if !takesAny(socket) {
		rc, err := socket.SyscallConn()
		if err != nil {
			return 0, err
		}
		switch room, err := hasRoom(rc); {
		case err != nil:
			return 0, err
		case !room:
			return 0, ErrWouldBlock
		}
	}
	return WriteTo(pc, b, addr)
}

// takesAny reports whether a write to socket never waits for room, so that
// there is no need to ask: macOS hands the datagram of a UDP socket to the
// interface at once, and fails with ENOBUFS where that has no room.
func takesAny(socket syscall.Conn) bool {
	if runtime.GOOS != "darwin" && runtime.GOOS != "ios" {
		return false
	}
	c, ok := socket.(interface{ LocalAddr() net.Addr })
	if !ok {
		return false
	}
	_, ok = c.LocalAddr().(*net.UDPAddr)
	return ok
}

// maxWrappers bounds how many conns that wrap each other socketOf looks through.
const maxWrappers = 32

// socketOf is the socket c writes to, nil for none that tells whether it has room.
func socketOf(c any) syscall.Conn {
	if !canPoll {
		return nil
	}
	for range maxWrappers {
		switch conn := c.(type) {
		case interface{ NetPacketConn() net.PacketConn }:
			c = conn.NetPacketConn()
		case syscall.Conn:
			return conn
		case interface{ RelayConn() net.Conn }:
			c = conn.RelayConn()
		default:
			return nil
		}
	}
	return nil
}

// A ForwardFunc relays p, a datagram a client sent to target, on the goroutine
// that captured it: it must not wait, and may not keep p. It returns
// [ErrWouldBlock] for a datagram it did not relay, as it would have waited,
// which is then left to the reader of the session; [errors.ErrUnsupported] the
// same, and to be called no more; and nil or any other error for one it is done
// with, relayed or lost. Several goroutines may call it at once.
type ForwardFunc func(p []byte, target netip.AddrPort) error

// Forward has f relay the datagrams of c, the conn of a UDP session, as they
// are captured, in place of waking the reader of c for each. c is to be read
// all the same, by one reader, for the datagrams f leaves: one is given to f
// only while the reader is done with all those before it, which it tells by its
// next read or wait, so that they stay in order. No datagram is given to f once
// c is closed, but a call of f may still go on then.
//
// It is the method
//
//	Forward(f ForwardFunc) error
//
// of c, as a capture.Session has. A conn that wraps another passes it on if it
// changes nothing of what is read, or has f see what its reads would return. It
// fails with [errors.ErrUnsupported] for a c without one, or whose own does: c
// is read as ever then.
func Forward(c any, f ForwardFunc) error {
	if c, ok := c.(interface{ Forward(f ForwardFunc) error }); ok {
		return c.Forward(f)
	}
	return errors.ErrUnsupported
}
