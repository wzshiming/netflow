package sniff

import (
	"context"

	"github.com/wzshiming/netflow/sniff/protocol"
)

// A Protocol is the protocol a [Handler] tells a flow by, from the first bytes
// of a TCP flow or the first datagrams of a UDP session, as [ProtocolOf]
// returns it from the ctx of the flow: one of package
// [github.com/wzshiming/netflow/sniff/protocol], which names them for what
// matches flows by them without importing this package.
type Protocol = protocol.Protocol

// The protocols a Handler tells, those of package
// [github.com/wzshiming/netflow/sniff/protocol]. A UDP session of QUIC is also
// one that carries on a connection the Handler followed, see QUIC migration of
// [Handler].
const (
	Unknown = protocol.Unknown
	TLS     = protocol.TLS
	HTTP    = protocol.HTTP
	HTTP2   = protocol.HTTP2
	SSH     = protocol.SSH
	SOCKS4  = protocol.SOCKS4
	SOCKS5  = protocol.SOCKS5
	QUIC    = protocol.QUIC
)

type protocolKey struct{}

// ProtocolOf returns the protocol a [Handler] told the flow of ctx by, "" for a
// flow no Handler read: one of another network than TCP and UDP, one whose
// conn refused a read deadline, or one no Handler served.
func ProtocolOf(ctx context.Context) Protocol {
	p, _ := ctx.Value(protocolKey{}).(Protocol)
	return p
}
