// Package flowconn provides the conns of the accepted flows a capture hands
// out without all the methods of their network, with what they lack: a
// [netflow.TCPConn], [netflow.UDPConn] or [netflow.ICMPConn] that does what it
// can of what its conn cannot.
package flowconn

import (
	"errors"
	"fmt"
	"net"
	"net/netip"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/internal/connwrap"
)

// TCP returns c as a [netflow.TCPConn]: c if it is one, else c with what it
// lacks, a CloseWrite that fails with [errors.ErrUnsupported] and a Reset that
// does what [connwrap.Reset] can.
func TCP(c net.Conn) netflow.TCPConn {
	if t, ok := c.(netflow.TCPConn); ok {
		return t
	}
	return connwrap.Conn{Conn: c}
}

// UDP returns c as a [netflow.UDPConn]: c if it is one, else c with an
// Unreachable that fails with [errors.ErrUnsupported]. It fails for a c that
// is no [net.PacketConn].
func UDP(c net.Conn) (netflow.UDPConn, error) {
	if u, ok := c.(netflow.UDPConn); ok {
		return u, nil
	}
	pc, ok := c.(net.PacketConn)
	if !ok {
		return nil, fmt.Errorf("netflow: the conn of a udp flow, a %T, is no net.PacketConn", c)
	}
	return udpConn{Conn: c, pc: pc}, nil
}

// udpConn is the conn of a UDP session without an Unreachable.
type udpConn struct {
	net.Conn
	pc net.PacketConn
}

func (c udpConn) ReadFrom(b []byte) (int, net.Addr, error)     { return c.pc.ReadFrom(b) }
func (c udpConn) WriteTo(b []byte, addr net.Addr) (int, error) { return c.pc.WriteTo(b, addr) }

func (udpConn) Unreachable(netip.AddrPort, netflow.UnreachableCode) error {
	return errors.ErrUnsupported
}

// ICMP returns c as a [netflow.ICMPConn]: c if it is one, else c with an
// Unreachable that fails with [errors.ErrUnsupported].
func ICMP(c net.Conn) netflow.ICMPConn {
	if i, ok := c.(netflow.ICMPConn); ok {
		return i
	}
	return icmpConn{c}
}

// icmpConn is the conn of an ICMP echo session without an Unreachable.
type icmpConn struct {
	net.Conn
}

func (icmpConn) Unreachable(netflow.UnreachableCode) error { return errors.ErrUnsupported }

// CheckCode returns an error for a code other than the constants of
// [netflow.UnreachableCode], as the Unreachable of a conn does.
func CheckCode(code netflow.UnreachableCode) error {
	if _, ok := code.ICMPv4(); !ok {
		return fmt.Errorf("netflow: unknown unreachable code %d", uint8(code))
	}
	return nil
}

// IsReset reports whether err of a socket tells that its peer reset the
// connection: [syscall.ECONNRESET], or what a socket of the system returns for
// it, as WSAECONNRESET on Windows.
func IsReset(err error) bool { return isAny(err, resetErrnos) }

// CodeOf returns the code of the Destination Unreachable error that err of a
// socket tells of: [netflow.PortUnreachable] for a refused connection or
// datagram, [syscall.ECONNREFUSED], [netflow.HostUnreachable] for
// [syscall.EHOSTUNREACH] and [netflow.NetUnreachable] for
// [syscall.ENETUNREACH], or what a socket of the system returns for them, as
// WSAECONNREFUSED on Windows. ok is false for any other err.
func CodeOf(err error) (code netflow.UnreachableCode, ok bool) {
	switch {
	case isAny(err, refusedErrnos):
		return netflow.PortUnreachable, true
	case isAny(err, hostUnreachableErrnos):
		return netflow.HostUnreachable, true
	case isAny(err, netUnreachableErrnos):
		return netflow.NetUnreachable, true
	}
	return 0, false
}

// isAny reports whether err is any of targets.
func isAny(err error, targets []error) bool {
	for _, target := range targets {
		if errors.Is(err, target) {
			return true
		}
	}
	return false
}
