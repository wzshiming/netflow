package netflow

import (
	"context"
	"net"
)

// A DialFunc dials a conn to address on network, as the DialContext of a
// [net.Dialer] does. The handlers that relay flows dial their targets with one,
// whose ctx carries the client of the flow, as [ClientAddr] returns it.
//
// A function that takes a DialFunc and returns one that dials with it, as those
// of package flowlog and of package tracker do, adds to every dial of the
// handler it is given to, and such functions compose:
//
//	dial := conns.DialContext(flowlog.DialContext(d.DialContext, nil))
type DialFunc func(ctx context.Context, network, address string) (net.Conn, error)

// A ListenPacketFunc opens a packet socket on network and the local address,
// as the ListenPacket of a [net.ListenConfig] does. Its ctx carries the client
// of the flow, as [ClientAddr] returns it. Functions that wrap one compose as
// those of a [DialFunc] do.
type ListenPacketFunc func(ctx context.Context, network, address string) (net.PacketConn, error)
