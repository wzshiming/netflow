// Package tracker keeps the conns the handlers dial and listen for, so that those of a family can be closed together: when the default interface of the family changes, as package defaultroute tells, the conns made on the one before would hang until they idle out, and closing them has the clients connect again at once.
package tracker

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"

	"github.com/wzshiming/netflow"
)

// Dialer dials and listens through Dialer and ListenConfig, keeping each conn it hands out until that is closed.
type Dialer struct {
	// Dialer dials.
	Dialer netflow.Dialer
	// ListenConfig listens.
	ListenConfig netflow.ListenConfig

	mu    sync.Mutex
	conns map[closer]bool // the value is whether the conn is IPv6
}

type closer interface{ Close() error }

var (
	_ netflow.Dialer       = (*Dialer)(nil)
	_ netflow.ListenConfig = (*Dialer)(nil)
)

func (d *Dialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	conn, err := d.Dialer.DialContext(ctx, network, address)
	if err != nil {
		return nil, err
	}
	tc := &trackedConn{Conn: conn, d: d}
	d.add(tc, isIPv6(conn.RemoteAddr()))
	return tc, nil
}

func (d *Dialer) ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error) {
	pc, err := d.ListenConfig.ListenPacket(ctx, network, address)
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

// CloseFamily closes every conn of the family still open, IPv6 or else IPv4, returning how many it closed.
func (d *Dialer) CloseFamily(ipv6 bool) int {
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
	return len(closing)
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
