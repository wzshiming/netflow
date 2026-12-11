// Package tracker keeps the conns the handlers dial and listen for, so that
// those of a network can be closed together.
//
// When the default interface of a network changes, as package defaultroute
// tells, the conns made on the one before would hang until they idle out;
// closing them has the clients connect again at once.
package tracker

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
)

// A Dialer dials and listens through Dial and Listen, keeping each conn it
// hands out until that is closed. Its DialContext and ListenPacket methods are
// what a handler dials and listens with:
//
//	d := &tracker.Dialer{}
//	h := &tcp.Handler{DialContext: d.DialContext}
//
// The zero value dials and listens with the zero [net.Dialer] and
// [net.ListenConfig]. A Dialer must not be copied after first use.
type Dialer struct {
	// Dial dials the conns. If nil, they are dialled with the zero
	// [net.Dialer].
	Dial func(ctx context.Context, network, address string) (net.Conn, error)

	// Listen opens the packet sockets. If nil, they are opened with the
	// zero [net.ListenConfig].
	Listen func(ctx context.Context, network, address string) (net.PacketConn, error)

	mu    sync.Mutex
	conns map[closer]bool // the value is whether the conn is IPv6
}

type closer interface{ Close() error }

var (
	zeroDialer       net.Dialer
	zeroListenConfig net.ListenConfig
)

// DialContext dials address on network with Dial and returns the conn, which
// the Dialer keeps until it is closed.
func (d *Dialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	dial := d.Dial
	if dial == nil {
		dial = zeroDialer.DialContext
	}
	conn, err := dial(ctx, network, address)
	if err != nil {
		return nil, err
	}
	tc := &trackedConn{Conn: conn, d: d}
	d.add(tc, isIPv6(conn.RemoteAddr()))
	return tc, nil
}

// ListenPacket opens a packet socket at address on network with Listen and
// returns it, which the Dialer keeps until it is closed.
func (d *Dialer) ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error) {
	listen := d.Listen
	if listen == nil {
		listen = zeroListenConfig.ListenPacket
	}
	pc, err := listen(ctx, network, address)
	if err != nil {
		return nil, err
	}
	tc := &trackedPacketConn{PacketConn: pc, d: d}
	d.add(tc, isIPv6(pc.LocalAddr()))
	return tc, nil
}

func (d *Dialer) add(c closer, ipv6 bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.conns == nil {
		d.conns = map[closer]bool{}
	}
	d.conns[c] = ipv6
}

func (d *Dialer) remove(c closer) {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.conns, c)
}

// CloseNetwork closes every conn of network, "ip4" or "ip6", that is still
// open, and returns how many it closed. A conn to or from an IPv4-mapped IPv6
// address is one of "ip4". It returns a [net.UnknownNetworkError] for another
// network.
//
// The network is what a Change of package defaultroute tells, so that the conns
// made over a default route that changed are closed with
// d.CloseNetwork(change.Network).
func (d *Dialer) CloseNetwork(network string) (int, error) {
	var ipv6 bool
	switch network {
	case "ip4":
	case "ip6":
		ipv6 = true
	default:
		return 0, net.UnknownNetworkError(network)
	}
	d.mu.Lock()
	var closing []closer
	for c, v6 := range d.conns {
		if v6 == ipv6 {
			closing = append(closing, c)
		}
	}
	d.mu.Unlock()
	for _, c := range closing {
		c.Close()
	}
	return len(closing), nil
}

// isIPv6 reports whether addr is an IPv6 one other than an IPv4-mapped one.
func isIPv6(addr net.Addr) bool {
	if addr == nil {
		return false
	}
	ap, err := netip.ParseAddrPort(addr.String())
	return err == nil && ap.Addr().Unmap().Is6()
}

type trackedConn struct {
	net.Conn
	d *Dialer
}

func (c *trackedConn) Close() error {
	c.d.remove(c)
	return c.Conn.Close()
}

// CloseWrite passes a half-close on, which the TCP handler relays.
func (c *trackedConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return errors.ErrUnsupported
}

// ReadFrom writes what r reads with the ReadFrom of the conn, if it has one: io.Copy between two sockets then moves the bytes inside the kernel, with splice(2) on Linux.
func (c *trackedConn) ReadFrom(r io.Reader) (int64, error) { return io.Copy(c.Conn, r) }

// WriteTo writes what the conn reads to w with the WriteTo of the conn, if it has one, see ReadFrom.
func (c *trackedConn) WriteTo(w io.Writer) (int64, error) { return io.Copy(w, c.Conn) }

// RelayConn is the conn the trackedConn passes its reads, writes, deadlines and copies on to, which the relay of package handler/tcp looks for.
func (c *trackedConn) RelayConn() net.Conn { return c.Conn }

type trackedPacketConn struct {
	net.PacketConn
	d *Dialer
}

func (c *trackedPacketConn) Close() error {
	c.d.remove(c)
	return c.PacketConn.Close()
}
