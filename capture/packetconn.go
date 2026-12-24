package capture

import (
	"errors"
	"fmt"
	"net"
	"net/netip"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/internal/flowconn"
)

// PacketConn is the conn of a UDP session: it reads the datagrams its client
// sent to any target and writes datagrams to its client from any source,
// with WriteFrom, the part a capture carries back its own way.
type PacketConn struct {
	*Session
	// Client is the address of the client, Target the destination of the
	// datagram that started the session, its LocalAddr and the source of Write.
	Client, Target netip.AddrPort
	// WriteFrom sends b to Client as a datagram from src, unmapped; it is not
	// called once the session is closed.
	WriteFrom func(b []byte, src netip.AddrPort) (int, error)
	// SendICMP, if not nil, sends Client the ICMP error e, one the ICMP of
	// the session can tell, as though a datagram it sent to target,
	// unmapped, met it on its way; it is not called once the session is
	// closed.
	SendICMP func(e netflow.ICMPError, target netip.AddrPort) error
}

var _ netflow.UDPConn = (*PacketConn)(nil)

// ReadFrom returns the next datagram and the target the client sent it to; a
// closed session or a passed deadline fails it even with datagrams queued.
func (c *PacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	n, target, err := c.ReadFromAddrPort(b)
	if err != nil {
		return 0, nil, err
	}
	return n, net.UDPAddrFromAddrPort(target), nil
}

// ReadFromAddrPort is ReadFrom with the target as an AddrPort, which it
// does not allocate for.
func (c *PacketConn) ReadFromAddrPort(b []byte) (int, netip.AddrPort, error) {
	d, err := c.Next()
	if err != nil {
		return 0, netip.AddrPort{}, err
	}
	n := copy(b, d.Payload)
	d.free()
	return n, d.Target, nil
}

func (c *PacketConn) Read(b []byte) (int, error) {
	n, _, err := c.ReadFrom(b)
	return n, err
}

// WriteTo sends b to the client as a datagram from addr, a *net.UDPAddr.
func (c *PacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	src, ok := addr.(*net.UDPAddr)
	if !ok {
		return 0, fmt.Errorf("capture: write udp from %v: not a *net.UDPAddr", addr)
	}
	return c.writeFrom(b, Unmap(src.AddrPort()))
}

// WriteToAddrPort sends b to the client as a datagram from addr.
func (c *PacketConn) WriteToAddrPort(b []byte, addr netip.AddrPort) (int, error) {
	return c.writeFrom(b, Unmap(addr))
}

// Write sends b to the client as a datagram from Target.
func (c *PacketConn) Write(b []byte) (int, error) {
	return c.writeFrom(b, c.Target)
}

func (c *PacketConn) writeFrom(b []byte, src netip.AddrPort) (int, error) {
	if c.Closed() {
		return 0, net.ErrClosed
	}
	return c.WriteFrom(b, src)
}

func (c *PacketConn) LocalAddr() net.Addr  { return net.UDPAddrFromAddrPort(c.Target) }
func (c *PacketConn) RemoteAddr() net.Addr { return net.UDPAddrFromAddrPort(c.Client) }

// WriteICMPTo sends the client the ICMP error e with SendICMP, as though a
// datagram it sent to target met it on its way. It fails for an e the ICMP of
// the session cannot tell, ICMPv6 for an IPv6 Client, with
// [errors.ErrUnsupported] without SendICMP, and with [net.ErrClosed] once the
// session is closed.
func (c *PacketConn) WriteICMPTo(e netflow.ICMPError, target netip.AddrPort) error {
	if err := flowconn.CheckICMP(e, c.Client.Addr().Unmap().Is6()); err != nil {
		return err
	}
	if c.SendICMP == nil {
		return errors.ErrUnsupported
	}
	if c.Closed() {
		return net.ErrClosed
	}
	return c.SendICMP(e, Unmap(target))
}
