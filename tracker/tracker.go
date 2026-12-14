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
	"net"
	"net/netip"
	"sync"
	"syscall"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/internal/addrport"
	"github.com/wzshiming/netflow/internal/connwrap"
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

// DialContext returns a function that dials with dial and has the Tracker keep
// the conn it returns until that is closed. If dial is nil, the zero
// [net.Dialer] dials.
func (t *Tracker) DialContext(dial netflow.DialFunc) netflow.DialFunc {
	dial = connwrap.DialOrZero(dial)
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		conn, err := dial(ctx, network, address)
		if err != nil {
			return nil, err
		}
		tc := &trackedConn{Conn: connwrap.Conn{Conn: conn}, t: t}
		t.add(tc, isIPv6(conn.RemoteAddr()))
		return tc, nil
	}
}

// ListenPacket returns a function that opens a packet socket with listen and
// has the Tracker keep it until it is closed. If listen is nil, the zero
// [net.ListenConfig] listens.
func (t *Tracker) ListenPacket(listen netflow.ListenPacketFunc) netflow.ListenPacketFunc {
	listen = connwrap.ListenPacketOrZero(listen)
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
	if a, ok := addr.(*net.IPAddr); ok {
		ip, _ := netip.AddrFromSlice(a.IP)
		return ip.Unmap().Is6()
	}
	return addrport.Of(addr).Addr().Is6()
}

// trackedConn is a tracked conn, which passes all but its Close on to the conn it wraps.
type trackedConn struct {
	connwrap.Conn
	t *Tracker
}

func (c *trackedConn) Close() error {
	c.t.remove(c)
	return c.Conn.Close()
}

// trackedPacketConn is a tracked packet conn, which passes all but its Close on
// to the conn it wraps. It gives the raw conn of that one too, so that a reader
// can wait for its next datagram without holding a buffer.
type trackedPacketConn struct {
	net.PacketConn
	t *Tracker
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
