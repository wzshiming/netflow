package relay

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"syscall"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/addrport"
	"github.com/wzshiming/netflow/datagram"
	"github.com/wzshiming/netflow/internal/connwrap"
)

// A tracker keeps the conns of the dial and listen functions it returns, each
// until it is closed, so that those of a network can be closed together: when
// the default interface of a network changes, as package defaultroute tells,
// the conns made on the one before would hang until they idle out, and
// closing them has the clients connect again at once.
//
// The zero value is a tracker with no conns, ready to use. A tracker must not
// be copied after first use.
type tracker struct {
	mu    sync.Mutex
	conns map[closer]bool // the value is whether the conn is IPv6
}

type closer interface{ Close() error }

// DialContext returns a function that dials with dial and has the tracker keep
// the conn it returns until that is closed. If dial is nil, the zero
// [net.Dialer] dials.
func (t *tracker) DialContext(dial netflow.DialFunc) netflow.DialFunc {
	dial = connwrap.DialOrZero(dial)
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		conn, err := dial(ctx, network, address)
		if err != nil {
			return nil, err
		}
		var tc net.Conn
		if pc, ok := conn.(net.PacketConn); ok && !isUDPConn(conn) {
			tc = &trackedPacketDialConn{Conn: conn, packet: pc, waiter: waiter{datagram.Waiter(conn)}, t: t}
		} else {
			tc = &trackedConn{Conn: connwrap.Conn{Conn: conn}, t: t}
		}
		t.add(tc, isIPv6(conn.RemoteAddr()))
		return tc, nil
	}
}

// isUDPConn reports whether conn is a *net.UDPConn, which, dialled, is
// connected: it reaches its target alone, though it is a net.PacketConn.
func isUDPConn(conn net.Conn) bool {
	_, ok := conn.(*net.UDPConn)
	return ok
}

// ListenPacket returns a function that opens a packet socket with listen and
// has the tracker keep it until it is closed. If listen is nil, the zero
// [net.ListenConfig] listens.
func (t *tracker) ListenPacket(listen netflow.ListenPacketFunc) netflow.ListenPacketFunc {
	listen = connwrap.ListenPacketOrZero(listen)
	return func(ctx context.Context, network, address string) (net.PacketConn, error) {
		pc, err := listen(ctx, network, address)
		if err != nil {
			return nil, err
		}
		tc := &trackedPacketConn{PacketConn: pc, waiter: waiter{datagram.Waiter(pc)}, t: t}
		t.add(tc, isIPv6(pc.LocalAddr()))
		return tc, nil
	}
}

func (t *tracker) add(c closer, ipv6 bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.conns == nil {
		t.conns = map[closer]bool{}
	}
	t.conns[c] = ipv6
}

func (t *tracker) remove(c closer) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.conns, c)
}

// CloseNetwork closes every conn of network, "ip4" or "ip6", that is still
// open, and returns how many it closed. A conn to or from an IPv4-mapped IPv6
// address is one of "ip4". It returns a [net.UnknownNetworkError] for another
// network.
//
// The network is what a Change of package defaultroute tells, so that the conns
// made over a default route that changed are closed with
// t.CloseNetwork(change.Network).
func (t *tracker) CloseNetwork(network string) (int, error) {
	var ipv6 bool
	switch network {
	case "ip4":
	case "ip6":
		ipv6 = true
	default:
		return 0, net.UnknownNetworkError(network)
	}
	t.mu.Lock()
	var closing []closer
	for c, v6 := range t.conns {
		if v6 == ipv6 {
			closing = append(closing, c)
		}
	}
	t.mu.Unlock()
	for _, c := range closing {
		c.Close()
	}
	return len(closing), nil
}

// isIPv6 reports whether addr is an IPv6 one other than an IPv4-mapped one.
func isIPv6(addr net.Addr) bool {
	if a, ok := addr.(*net.IPAddr); ok {
		ip, _ := netip.AddrFromSlice(a.IP)
		return ip.Unmap().Is6()
	}
	return addrport.Of(addr).Addr().Is6()
}

// trackedConn is a tracked conn, which passes all but its Close on to the conn it wraps.
type trackedConn struct {
	connwrap.Conn
	t *tracker
}

func (c *trackedConn) Close() error {
	c.t.remove(c)
	return c.Conn.Close()
}

// trackedPacketDialConn is a tracked dialled conn that is a net.PacketConn and
// can address any destination, as the UDP association of a SOCKS5 proxy can:
// it stays a net.PacketConn, so that udp.Proxied relays a session through it
// full cone, as through the conn it wraps. It passes all but its Close on to
// that conn; the ReadFrom and WriteTo of a packet conn take the names of the
// copies a [connwrap.Conn] passes on, which a datagram conn has no use for.
type trackedPacketDialConn struct {
	net.Conn
	waiter
	packet net.PacketConn
	t      *tracker
}

// waiter waits for a datagram of a conn as its func does, that of [datagram.Waiter], nil where it cannot tell.
type waiter struct{ wait func() error }

// WaitRead waits for the next datagram, so that a reader holds no buffer until it is there, or returns [errors.ErrUnsupported].
func (w waiter) WaitRead() error {
	if w.wait == nil {
		return errors.ErrUnsupported
	}
	return w.wait()
}

func (c *trackedPacketDialConn) Close() error {
	c.t.remove(c)
	return c.Conn.Close()
}

func (c *trackedPacketDialConn) ReadFrom(b []byte) (int, net.Addr, error) {
	return c.packet.ReadFrom(b)
}

func (c *trackedPacketDialConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	return c.packet.WriteTo(b, addr)
}

// ReadFromAddrPort reads a datagram from the conn c wraps, see [addrport.ReadFrom].
func (c *trackedPacketDialConn) ReadFromAddrPort(b []byte) (int, netip.AddrPort, error) {
	return addrport.ReadFrom(c.packet, b)
}

// WriteToAddrPort writes a datagram with the conn c wraps, see [addrport.WriteTo].
func (c *trackedPacketDialConn) WriteToAddrPort(b []byte, addr netip.AddrPort) (int, error) {
	return addrport.WriteTo(c.packet, b, addr)
}

// TryWriteToAddrPort writes a datagram with the conn c wraps, see
// [addrport.TryWriteTo].
func (c *trackedPacketDialConn) TryWriteToAddrPort(b []byte, addr netip.AddrPort) (int, error) {
	return addrport.TryWriteTo(c.packet, b, addr)
}

// trackedPacketConn is a tracked packet conn, which passes all but its Close on
// to the conn it wraps. It waits for a datagram of that one too, so that a reader
// holds no buffer until there is one, and gives its raw conn.
type trackedPacketConn struct {
	net.PacketConn
	waiter
	t *tracker
}

func (c *trackedPacketConn) Close() error {
	c.t.remove(c)
	return c.PacketConn.Close()
}

// SyscallConn returns the raw conn of the conn c wraps, or
// [errors.ErrUnsupported] if it has none.
func (c *trackedPacketConn) SyscallConn() (syscall.RawConn, error) {
	if sc, ok := c.PacketConn.(syscall.Conn); ok {
		return sc.SyscallConn()
	}
	return nil, errors.ErrUnsupported
}

// ReadFromAddrPort reads a datagram from the conn c wraps, see
// [addrport.ReadFrom].
func (c *trackedPacketConn) ReadFromAddrPort(b []byte) (int, netip.AddrPort, error) {
	return addrport.ReadFrom(c.PacketConn, b)
}

// WriteToAddrPort writes a datagram with the conn c wraps, see
// [addrport.WriteTo].
func (c *trackedPacketConn) WriteToAddrPort(b []byte, addr netip.AddrPort) (int, error) {
	return addrport.WriteTo(c.PacketConn, b, addr)
}

// TryWriteToAddrPort writes a datagram with the conn c wraps, see
// [addrport.TryWriteTo].
func (c *trackedPacketConn) TryWriteToAddrPort(b []byte, addr netip.AddrPort) (int, error) {
	return addrport.TryWriteTo(c.PacketConn, b, addr)
}
