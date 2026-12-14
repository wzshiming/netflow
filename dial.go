package netflow

import (
	"context"
	"net"
)

// A Dialer dials a conn to address on network. A [*net.Dialer] is one. The
// handlers that relay flows dial their targets with one, whose ctx carries the
// client of the flow, as [ClientAddr] returns it.
type Dialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

// A PacketListener opens a packet socket on network and the local address. A
// [*net.ListenConfig] is one. Its ctx carries the client of the flow, as
// [ClientAddr] returns it.
type PacketListener interface {
	ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error)
}

// The DialFunc type is an adapter to allow the use of ordinary functions, and
// the DialContext method of a [Dialer], as a Dialer. If f is a function with the
// appropriate signature, DialFunc(f) is a Dialer that calls f.
//
// A function that takes a DialFunc and returns one that dials with it, as the
// DialContext of package flowlog does, adds to every dial of the handler it is
// given to, and such functions compose, each wrapping the dial of the next:
//
//	dial := flowlog.DialContext(d.DialContext, nil)
type DialFunc func(ctx context.Context, network, address string) (net.Conn, error)

// DialContext calls f(ctx, network, address).
func (f DialFunc) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return f(ctx, network, address)
}

// The ListenPacketFunc type is an adapter to allow the use of ordinary
// functions, and the ListenPacket method of a [PacketListener], as a
// PacketListener. If f is a function with the appropriate signature,
// ListenPacketFunc(f) is a PacketListener that calls f. Functions that wrap one
// compose as those of a [DialFunc] do.
type ListenPacketFunc func(ctx context.Context, network, address string) (net.PacketConn, error)

// ListenPacket calls f(ctx, network, address).
func (f ListenPacketFunc) ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error) {
	return f(ctx, network, address)
}
