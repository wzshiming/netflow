package netflow

import (
	"context"
	"net"
)

type clientAddrKey struct{}

// WithClientAddr returns a copy of ctx that carries addr as the address of the
// client a dial or listen serves.
//
// A handler passes the source of its flow, a [*net.TCPAddr], a [*net.UDPAddr]
// or for icmp a [*net.IPAddr], to the dials and listens it makes for the flow,
// so that what dials and listens for it can tell its clients apart.
func WithClientAddr(ctx context.Context, addr net.Addr) context.Context {
	return context.WithValue(ctx, clientAddrKey{}, addr)
}

// ClientAddr returns the client address ctx carries, as [WithClientAddr] stored
// it, or nil if it carries none.
func ClientAddr(ctx context.Context) net.Addr {
	addr, _ := ctx.Value(clientAddrKey{}).(net.Addr)
	return addr
}
