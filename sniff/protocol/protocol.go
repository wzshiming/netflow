// Package protocol names the protocols package sniff tells a flow by, from
// the first bytes of a TCP flow or the first datagrams of a UDP session. It
// imports nothing, so that what matches flows by their protocol, as the rules
// of package rule do, names them without importing sniff and what sniff reads
// the protocols with.
package protocol

// A Protocol is a protocol package sniff tells a flow by. Its value is the
// name of the protocol in the patterns of package
// [github.com/wzshiming/cmux/pattern].
type Protocol string

const (
	// Unknown is the protocol of a flow that was read and told none of the
	// others by: a client that sends what none of them starts with, or
	// nothing within the timeout, as that of a protocol whose server speaks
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
	// domain.
	QUIC Protocol = "quic"
)
