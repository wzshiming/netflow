package udp

import (
	"context"
	"net"
	"sync"
	"time"

	"github.com/wzshiming/netflow"
)

// Split returns a listener whose sockets send the datagrams of a session
// through a socket of inner until the session sends a datagram that match
// reports, given the datagram and its destination, and from then on through a
// socket of divert, the socket of inner closed and its reads going on with that
// of divert. It serves the traffic that has to leave the machine as it is,
// such as the transport of a VPN running on it: sent through a way that may
// itself go over the VPN, it would wait for itself. A nil match diverts
// nothing, and the listener is then that of inner.
//
// A socket is opened at the first datagram, so a session that only ever sends
// datagrams that match reports needs nothing of inner, which may refuse UDP
// altogether. A session whose socket of divert fails to open keeps the socket
// it has.
func Split(inner, divert netflow.PacketListener, match func(b []byte, addr net.Addr) bool) netflow.ListenPacketFunc {
	if match == nil {
		return inner.ListenPacket
	}
	return splitter{inner: inner, divert: divert, match: match}.ListenPacket
}

type splitter struct {
	inner, divert netflow.PacketListener
	match         func(b []byte, addr net.Addr) bool
}

func (s splitter) ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error) {
	return &splitConn{ctx: ctx, network: network, address: address, split: s, ready: make(chan struct{}), done: make(chan struct{})}, nil
}

// splitConn is a socket of a session of Split.
type splitConn struct {
	ctx              context.Context
	network, address string
	split            splitter

	// ready is closed once pc is first set, done once the conn is closed.
	ready, done chan struct{}

	mu       sync.Mutex
	pc       net.PacketConn
	diverted bool
	closed   bool
}

// WriteTo sends b through the socket of the session, opening it first, or that of divert once match reports b.
func (c *splitConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	pc, err := c.socket(c.split.match(b, addr))
	if err != nil {
		return 0, err
	}
	return pc.WriteTo(b, addr)
}

// socket returns the socket to send through: the one open unless it is inner's and divert asks for divert's.
// A session that cannot open divert's keeps the socket it has.
func (c *splitConn) socket(divert bool) (net.PacketConn, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil, net.ErrClosed
	}
	if c.pc != nil && (c.diverted || !divert) {
		return c.pc, nil
	}
	listener := c.split.inner
	if divert {
		listener = c.split.divert
	}
	pc, err := listener.ListenPacket(c.ctx, c.network, c.address)
	if err != nil {
		if c.pc != nil {
			return c.pc, nil
		}
		return nil, err
	}
	old := c.pc
	c.pc, c.diverted = pc, divert
	if old == nil {
		close(c.ready)
	} else {
		// A read on it returns, and goes on with pc.
		old.Close()
	}
	return pc, nil
}

func (c *splitConn) current() net.PacketConn {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.pc
}

// ReadFrom reads from the socket of the session once one is open, following it to divert's.
func (c *splitConn) ReadFrom(b []byte) (int, net.Addr, error) {
	select {
	case <-c.ready:
	case <-c.done:
		return 0, nil, net.ErrClosed
	}
	for {
		pc := c.current()
		n, addr, err := pc.ReadFrom(b)
		if err != nil {
			c.mu.Lock()
			moved := !c.closed && c.pc != pc
			c.mu.Unlock()
			if moved {
				continue
			}
		}
		return n, addr, err
	}
}

func (c *splitConn) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return net.ErrClosed
	}
	c.closed = true
	close(c.done)
	if c.pc != nil {
		return c.pc.Close()
	}
	return nil
}

func (c *splitConn) LocalAddr() net.Addr {
	if pc := c.current(); pc != nil {
		return pc.LocalAddr()
	}
	return &net.UDPAddr{}
}

func (c *splitConn) SetDeadline(t time.Time) error {
	if pc := c.current(); pc != nil {
		return pc.SetDeadline(t)
	}
	return nil
}

func (c *splitConn) SetReadDeadline(t time.Time) error {
	if pc := c.current(); pc != nil {
		return pc.SetReadDeadline(t)
	}
	return nil
}

func (c *splitConn) SetWriteDeadline(t time.Time) error {
	if pc := c.current(); pc != nil {
		return pc.SetWriteDeadline(t)
	}
	return nil
}
