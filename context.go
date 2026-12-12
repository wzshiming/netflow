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

type domainKey struct{}

// WithDomain returns a copy of ctx that carries domain as the domain name the
// client of a flow asked for, which the flow's destination address does not
// tell: the server name of a TLS ClientHello, or the Host of an HTTP request,
// as package sniff finds them.
//
// A [DomainMux] dispatches flows by it, and the handlers pass ctx on to what
// they dial with, so that a dial can name the domain in place of the address.
func WithDomain(ctx context.Context, domain string) context.Context {
	return context.WithValue(ctx, domainKey{}, domain)
}

// Domain returns the domain name ctx carries, as [WithDomain] stored it, or ""
// if it carries none.
func Domain(ctx context.Context) string {
	domain, _ := ctx.Value(domainKey{}).(string)
	return domain
}
