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

// A Tracker keeps the conns of the dial and listen functions it returns, each
// until it is closed, so that those of a network can be closed together. Give
// its functions to the handlers:
//
//	var conns tracker.Tracker
//	h := &tcp.Handler{DialContext: conns.DialContext(nil)}
//
// The zero value is a Tracker with no conns, ready to use. A Tracker must not
// be copied after first use.
type Tracker struct {
	mu    sync.Mutex
	conns map[closer]bool // the value is whether the conn is IPv6
}

type closer interface{ Close() error }

var (
	zeroDialer       net.Dialer
	zeroListenConfig net.ListenConfig
)

// DialContext returns a function that dials with dial and has the Tracker keep
// the conn it returns until that is closed. If dial is nil, the zero
// [net.Dialer] dials.
func (t *Tracker) DialContext(dial func(ctx context.Context, network, address string) (net.Conn, error)) func(ctx context.Context, network, address string) (net.Conn, error) {
	if dial == nil {
		dial = zeroDialer.DialContext
	}
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		conn, err := dial(ctx, network, address)
		if err != nil {
			return nil, err
		}
		tc := &trackedConn{Conn: conn, t: t}
		t.add(tc, isIPv6(conn.RemoteAddr()))
		return tc, nil
	}
}

// ListenPacket returns a function that opens a packet socket with listen and
// has the Tracker keep it until it is closed. If listen is nil, the zero
// [net.ListenConfig] listens.
func (t *Tracker) ListenPacket(listen func(ctx context.Context, network, address string) (net.PacketConn, error)) func(ctx context.Context, network, address string) (net.PacketConn, error) {
	if listen == nil {
		listen = zeroListenConfig.ListenPacket
	}
	return func(ctx context.Context, network, address string) (net.PacketConn, error) {
		pc, err := listen(ctx, network, address)
		if err != nil {
			return nil, err
		}
		tc := &trackedPacketConn{PacketConn: pc, t: t}
		t.add(tc, isIPv6(pc.LocalAddr()))
		return tc, nil
	}
}

func (t *Tracker) add(c closer, ipv6 bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.conns == nil {
		t.conns = map[closer]bool{}
	}
	t.conns[c] = ipv6
}

func (t *Tracker) remove(c closer) {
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
func (t *Tracker) CloseNetwork(network string) (int, error) {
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
	if addr == nil {
		return false
	}
	ap, err := netip.ParseAddrPort(addr.String())
	return err == nil && ap.Addr().Unmap().Is6()
}

type trackedConn struct {
	net.Conn
	t *Tracker
}

func (c *trackedConn) Close() error {
	c.t.remove(c)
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
	t *Tracker
}

func (c *trackedPacketConn) Close() error {
	c.t.remove(c)
	return c.PacketConn.Close()
}
