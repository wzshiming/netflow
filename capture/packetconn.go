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
	// SendUnreachable, if not nil, sends Client a Destination Unreachable
	// error of code, one of the constants of [netflow.UnreachableCode], as
	// though a datagram it sent to target, unmapped, met it on its way; it
	// is not called once the session is closed.
	SendUnreachable func(target netip.AddrPort, code netflow.UnreachableCode) error
}

var _ netflow.UDPConn = (*PacketConn)(nil)

// ReadFrom returns the next datagram and the target the client sent it to; a
// closed session or a passed deadline fails it even with datagrams queued.
func (c *PacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	d, err := c.Next()
	if err != nil {
		return 0, nil, err
	}
	return copy(b, d.Payload), net.UDPAddrFromAddrPort(d.Target), nil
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

// Unreachable sends the client an ICMP error of code with SendUnreachable, as
// though a datagram it sent to target met it on its way. It fails with
// [errors.ErrUnsupported] without SendUnreachable, and with [net.ErrClosed]
// once the session is closed.
func (c *PacketConn) Unreachable(target netip.AddrPort, code netflow.UnreachableCode) error {
	if err := flowconn.CheckCode(code); err != nil {
		return err
	}
	if c.SendUnreachable == nil {
		return errors.ErrUnsupported
	}
	if c.Closed() {
		return net.ErrClosed
	}
	return c.SendUnreachable(Unmap(target), code)
}
