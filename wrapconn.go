package netflow

import (
	"context"
	"net"
	"net/netip"
)

// WrapConnHandler returns a handler that serves each flow with next, the conn
// next accepts passed through wrap first: to count, watch or change what every
// flow carries, whichever handler of next serves it. wrap is called once per
// accepted flow, with the flow, to tell its network, target and client, and
// not for a flow refused; the conn it returns is the one next reads, writes
// and closes, and wrap may return conn itself to leave a flow as it is.
//
// A flow of each network stays one, a [TCPFlow], [UDPFlow] or [ICMPFlow] that
// refuses as the flow it wraps does, and its conn keeps the methods of its
// network beyond net.Conn, which go to the conn wrap was given: the CloseWrite
// and Reset of a [TCPConn], a Reset then closing the wrapper too, the
// WriteICMPTo of a [UDPConn] and the WriteICMP of an [ICMPConn]. The datagrams
// of a UDP session go through the ReadFrom and WriteTo of the wrapper if it is
// a [net.PacketConn], and else past it, through those of the conn it wraps.
func WrapConnHandler(next Handler, wrap func(f Flow, conn net.Conn) net.Conn) Handler {
	return HandlerFunc(func(ctx context.Context, f Flow) {
		next.ServeFlow(ctx, wrapFlow(f, wrap))
	})
}

var (
	_ TCPFlow  = wrappingTCPFlow{}
	_ UDPFlow  = wrappingUDPFlow{}
	_ ICMPFlow = wrappingICMPFlow{}
	_ TCPConn  = wrappedTCPConn{}
	_ UDPConn  = wrappedUDPConn{}
	_ ICMPConn = wrappedICMPConn{}
)

// wrapFlow returns f, the conn it accepts passed through wrap with f: a flow of TCP, UDP or ICMP stays one, its conn keeping what the conn of its network does beyond net.Conn.
func wrapFlow(f Flow, wrap func(Flow, net.Conn) net.Conn) Flow {
	switch f := f.(type) {
	case TCPFlow:
		return wrappingTCPFlow{f, wrap}
	case UDPFlow:
		return wrappingUDPFlow{f, wrap}
	case ICMPFlow:
		return wrappingICMPFlow{f, wrap}
	}
	return f
}

type wrappingTCPFlow struct {
	TCPFlow
	wrap func(Flow, net.Conn) net.Conn
}

func (f wrappingTCPFlow) AcceptTCP() (TCPConn, error) {
	conn, err := f.TCPFlow.AcceptTCP()
	if err != nil {
		return nil, err
	}
	return wrappedTCPConn{Conn: f.wrap(f.TCPFlow, conn), inner: conn}, nil
}

// wrappedTCPConn is the wrapped conn of a TCP flow; its half-close and reset are those of the conn it wraps.
type wrappedTCPConn struct {
	net.Conn
	inner TCPConn
}

func (c wrappedTCPConn) CloseWrite() error { return c.inner.CloseWrite() }

// Reset resets the client, then closes the wrapper, which then finds the conn closed already.
func (c wrappedTCPConn) Reset() error {
	err := c.inner.Reset()
	c.Conn.Close()
	return err
}

type wrappingUDPFlow struct {
	UDPFlow
	wrap func(Flow, net.Conn) net.Conn
}

func (f wrappingUDPFlow) AcceptUDP() (UDPConn, error) {
	conn, err := f.UDPFlow.AcceptUDP()
	if err != nil {
		return nil, err
	}
	wrapped := f.wrap(f.UDPFlow, conn)
	packet, ok := wrapped.(net.PacketConn)
	if !ok {
		packet = conn
	}
	return wrappedUDPConn{Conn: wrapped, packet: packet, inner: conn}, nil
}

// wrappedUDPConn is the wrapped conn of a UDP flow: its datagrams pass through the wrapper, unless it is no net.PacketConn, and its ICMP errors go through the conn it wraps.
type wrappedUDPConn struct {
	net.Conn
	packet net.PacketConn
	inner  UDPConn
}

func (c wrappedUDPConn) ReadFrom(p []byte) (int, net.Addr, error) { return c.packet.ReadFrom(p) }

func (c wrappedUDPConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	return c.packet.WriteTo(p, addr)
}

func (c wrappedUDPConn) WriteICMPTo(e ICMPError, target netip.AddrPort) error {
	return c.inner.WriteICMPTo(e, target)
}

type wrappingICMPFlow struct {
	ICMPFlow
	wrap func(Flow, net.Conn) net.Conn
}

func (f wrappingICMPFlow) AcceptICMP() (ICMPConn, error) {
	conn, err := f.ICMPFlow.AcceptICMP()
	if err != nil {
		return nil, err
	}
	return wrappedICMPConn{Conn: f.wrap(f.ICMPFlow, conn), inner: conn}, nil
}

// wrappedICMPConn is the wrapped conn of an ICMP echo session; its ICMP errors go through the conn it wraps.
type wrappedICMPConn struct {
	net.Conn
	inner ICMPConn
}

func (c wrappedICMPConn) WriteICMP(e ICMPError) error { return c.inner.WriteICMP(e) }
