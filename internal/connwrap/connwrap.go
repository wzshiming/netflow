// Package connwrap provides what the conns of package flowlog and of package
// tracker share: the dial and listen functions for nil, and a wrapper of a
// conn that keeps the methods a relay looks for.
package connwrap

import (
	"errors"
	"io"
	"net"

	"github.com/wzshiming/netflow"
)

var (
	zeroDialer       net.Dialer
	zeroListenConfig net.ListenConfig
)

// DialOrZero returns dial, or the DialContext of the zero [net.Dialer] if dial is nil.
func DialOrZero(dial netflow.DialFunc) netflow.DialFunc {
	if dial == nil {
		return zeroDialer.DialContext
	}
	return dial
}

// ListenPacketOrZero returns listen, or the ListenPacket of the zero [net.ListenConfig] if listen is nil.
func ListenPacketOrZero(listen netflow.ListenPacketFunc) netflow.ListenPacketFunc {
	if listen == nil {
		return zeroListenConfig.ListenPacket
	}
	return listen
}

// Conn is a conn that passes everything on to the one it embeds, the methods
// a relay looks for included, which embedding the net.Conn alone would hide.
// Embed it in a wrapper and override what the wrapper adds to; one that
// overrides Read or Write overrides ReadFrom and WriteTo too, which bypass them.
type Conn struct {
	net.Conn
}

// CloseWrite passes a half-close on, which the TCP handler relays.
func (c Conn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return errors.ErrUnsupported
}

// ReadFrom writes what r reads with the ReadFrom of the conn, if it has one:
// io.Copy between two sockets then moves the bytes inside the kernel, with
// splice(2) on Linux.
func (c Conn) ReadFrom(r io.Reader) (int64, error) { return io.Copy(c.Conn, r) }

// WriteTo writes what the conn reads to w with the WriteTo of the conn, if it has one, see ReadFrom.
func (c Conn) WriteTo(w io.Writer) (int64, error) { return io.Copy(w, c.Conn) }

// RelayConn is the conn reads, writes, deadlines and copies are passed on to:
// a relay that knows it, as package handler/tcp does, may interrupt a copy of
// the wrapper with a deadline where it may interrupt one of the conn.
func (c Conn) RelayConn() net.Conn { return c.Conn }
