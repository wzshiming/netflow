package sniff

import "context"

// A Protocol is the protocol a [Handler] tells a flow by, from the first bytes
// of a TCP flow or the first datagrams of a UDP session, as [ProtocolOf]
// returns it from the ctx of the flow. Its value is the name of the protocol
// in the patterns of package [github.com/wzshiming/cmux/pattern].
type Protocol string

const (
	// Unknown is the protocol of a flow the Handler read and told none of
	// the others by: a client that sends what none of them starts with, or
	// nothing within the Timeout, as that of a protocol whose server speaks
	// first. It tells no domain.
	Unknown Protocol = "unknown"
	// TLS is a TLS connection over TCP, as HTTPS is: its client sends a
	// ClientHello first, whose server name is the domain.
	TLS Protocol = "tls"
	// HTTP is an HTTP/1 connection over TCP: its client sends a request
	// first, whose Host is the domain.
	HTTP Protocol = "http"
	// HTTP2 is an HTTP/2 connection over TCP without TLS: its client sends
	// the preface of HTTP/2 first. It tells no domain.
	HTTP2 Protocol = "http2"
	// SSH is an SSH connection over TCP whose client sends its version
	// first. It tells no domain.
	SSH Protocol = "ssh"
	// SOCKS4 is a SOCKS4 connection over TCP: its client sends a request
	// first. It tells no domain.
	SOCKS4 Protocol = "socks4"
	// SOCKS5 is a SOCKS5 connection over TCP: its client sends a greeting
	// first. It tells no domain.
	SOCKS5 Protocol = "socks5"
	// QUIC is a QUIC connection over UDP, as HTTP/3 is: its client sends an
	// Initial packet with a ClientHello first, whose server name is the
	// domain, or carries on a connection the Handler followed, see QUIC
	// migration of [Handler].
	QUIC Protocol = "quic"
)

type protocolKey struct{}

// ProtocolOf returns the protocol a [Handler] told the flow of ctx by, "" for a
// flow no Handler read: one of another network than TCP and UDP, one whose
// conn refused a read deadline, or one no Handler served.
func ProtocolOf(ctx context.Context) Protocol {
	p, _ := ctx.Value(protocolKey{}).(Protocol)
	return p
}
