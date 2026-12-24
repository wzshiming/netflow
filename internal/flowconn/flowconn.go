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
	"github.com/wzshiming/netflow/addrport"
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

// UDP returns c as a [netflow.UDPConn]: c if it is one, else c with a
// WriteICMPTo that fails with [errors.ErrUnsupported]. It fails for a c that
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

// udpConn is the conn of a UDP session without a WriteICMPTo.
type udpConn struct {
	net.Conn
	pc net.PacketConn
}

func (c udpConn) ReadFrom(b []byte) (int, net.Addr, error)     { return c.pc.ReadFrom(b) }
func (c udpConn) WriteTo(b []byte, addr net.Addr) (int, error) { return c.pc.WriteTo(b, addr) }

func (c udpConn) ReadFromAddrPort(b []byte) (int, netip.AddrPort, error) {
	return addrport.ReadFrom(c.pc, b)
}

func (c udpConn) WriteToAddrPort(b []byte, addr netip.AddrPort) (int, error) {
	return addrport.WriteTo(c.pc, b, addr)
}

// RelayConn is the conn the reads of c are passed on to, see [connwrap.Conn.RelayConn].
func (c udpConn) RelayConn() net.Conn { return c.Conn }

// Forward forwards the datagrams of the conn, where it can, see [addrport.Forward].
func (c udpConn) Forward(f addrport.ForwardFunc) error { return addrport.Forward(c.pc, f) }

func (udpConn) WriteICMPTo(netflow.ICMPError, netip.AddrPort) error {
	return errors.ErrUnsupported
}

// ICMP returns c as a [netflow.ICMPConn]: c if it is one, else c with a
// WriteICMP that fails with [errors.ErrUnsupported].
func ICMP(c net.Conn) netflow.ICMPConn {
	if i, ok := c.(netflow.ICMPConn); ok {
		return i
	}
	return icmpConn{c}
}

// icmpConn is the conn of an ICMP echo session without a WriteICMP.
type icmpConn struct {
	net.Conn
}

// RelayConn is the conn the reads of c are passed on to, see [connwrap.Conn.RelayConn].
func (c icmpConn) RelayConn() net.Conn { return c.Conn }

func (icmpConn) WriteICMP(netflow.ICMPError) error { return errors.ErrUnsupported }

// AcceptTCP returns the conn an accept returned, c, as [TCP] does, or the
// error err of the accept, so that an AcceptTCP is
//
//	return flowconn.AcceptTCP(accept())
func AcceptTCP(c net.Conn, err error) (netflow.TCPConn, error) {
	if err != nil {
		return nil, err
	}
	return TCP(c), nil
}

// AcceptUDP returns c as [UDP] does, or err, see [AcceptTCP]. It closes a c
// that is no [net.PacketConn].
func AcceptUDP(c net.Conn, err error) (netflow.UDPConn, error) {
	if err != nil {
		return nil, err
	}
	u, err := UDP(c)
	if err != nil {
		c.Close()
		return nil, err
	}
	return u, nil
}

// AcceptICMP returns c as [ICMP] does, or err, see [AcceptTCP].
func AcceptICMP(c net.Conn, err error) (netflow.ICMPConn, error) {
	if err != nil {
		return nil, err
	}
	return ICMP(c), nil
}

// CheckICMP returns an error for an e that the ICMP of a session cannot tell,
// ICMPv6 for an IPv6 one, as a WriteICMP or WriteICMPTo does.
func CheckICMP(e netflow.ICMPError, ipv6 bool) error {
	ok := false
	if ipv6 {
		_, _, _, ok = e.ICMPv6()
	} else {
		_, _, _, ok = e.ICMPv4()
	}
	if !ok {
		family := "ICMP"
		if ipv6 {
			family = "ICMPv6"
		}
		return fmt.Errorf("netflow: %s cannot tell %v", family, e)
	}
	return nil
}
