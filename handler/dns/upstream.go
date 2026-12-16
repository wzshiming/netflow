package dns

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/addrport"
	"github.com/wzshiming/netflow/internal/connwrap"
)

// errDown fails the messages a failed upstream conn left unanswered.
var errDown = errors.New("dns: upstream conn failed")

// An Upstream is a DNS server as a [Handler] asks it, one of its Upstreams,
// which [ParseUpstream] parses and [Upstream.String] names.
type Upstream struct {
	// Network is "tcp" or "udp", which the Handler dials Address with.
	Network string
	// Address is the host:port of the server.
	Address string
	// TLS tells that the server is asked over TLS, its certificate verified
	// for ServerName.
	TLS        bool
	ServerName string
}

// String returns the name of u as Upstreams takes it, which [ParseUpstream]
// parses back to u: its host:port alone for one asked over TCP, a udp:// URL
// for one asked over UDP, and a tls:// URL for one asked over TLS, with the
// sni of its ServerName unless that is the host of Address.
func (u Upstream) String() string {
	switch {
	case u.TLS:
		name := "tls://" + u.Address
		if host, _, err := net.SplitHostPort(u.Address); err != nil || host != u.ServerName {
			name += "?" + url.Values{"sni": {u.ServerName}}.Encode()
		}
		return name
	case u.Network == "udp":
		return "udp://" + u.Address
	}
	return u.Address
}

// Default ports of the upstreams named without one.
const (
	portDNS    = "53"
	portDNSTLS = "853"
)

// ParseUpstream parses name, a server of [Handler.Upstreams]: a host:port
// asked over TCP, or a URL whose scheme tells how it is asked, with the
// default port of the scheme if it gives none.
func ParseUpstream(name string) (Upstream, error) {
	if !strings.Contains(name, "://") {
		return Upstream{Network: "tcp", Address: name}, nil
	}
	u, err := url.Parse(name)
	if err != nil {
		return Upstream{}, fmt.Errorf("dns: upstream %q: %w", name, err)
	}
	if u.Hostname() == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.Fragment != "" {
		return Upstream{}, fmt.Errorf("dns: upstream %q: want scheme://host[:port]", name)
	}
	query := u.Query()
	var up Upstream
	port := portDNS
	switch u.Scheme {
	case "udp", "tcp":
		up.Network = u.Scheme
		if len(query) != 0 {
			return Upstream{}, fmt.Errorf("dns: upstream %q: %s takes no query", name, u.Scheme)
		}
	case "tls":
		up.Network, up.TLS, port = "tcp", true, portDNSTLS
		up.ServerName = query.Get("sni")
		if query.Del("sni"); len(query) != 0 {
			return Upstream{}, fmt.Errorf("dns: upstream %q: tls takes sni alone", name)
		}
	default:
		return Upstream{}, fmt.Errorf("dns: upstream %q: unknown scheme %q, want udp, tcp or tls", name, u.Scheme)
	}
	if u.Port() != "" {
		port = u.Port()
	}
	up.Address = net.JoinHostPort(u.Hostname(), port)
	if up.TLS && up.ServerName == "" {
		up.ServerName = u.Hostname()
	}
	return up, nil
}

// link is the conn to one upstream, which every flow sends its messages on, each under an ID of its own there, and its dial before.
type link struct {
	up Upstream
	// ctx carries the values of the dial and ends with the link; cancel ends it, and with it the dial and the conn.
	ctx    context.Context
	cancel context.CancelFunc
	// dialled is closed once the dial is back: with conn, or else err.
	dialled chan struct{}
	conn    net.Conn
	err     error
	// writing is held to write one message whole.
	writing sync.Mutex

	// mu guards the rest: next, the ID given last, pending, the messages sent and not answered by the ID they were sent under, and down, closed once the conn failed.
	mu      sync.Mutex
	next    uint16
	pending map[uint16]chan []byte
	failed  bool
	down    chan struct{}
}

// datagram reports whether l carries each message in a datagram of its own, unframed, as DNS over UDP does.
func (l *link) datagram() bool { return l.up.Network == "udp" }

// udpResend is how long a query over UDP awaits its reply before it is sent again, the wait doubling after each send:
// a datagram, unlike a stream, is lost without either end knowing.
var udpResend = time.Second

// exchange sends query to the upstream named address and returns its reply, within ctx; a query that a failed conn
// left unanswered is sent once more on a new one, and one a server over UDP answered truncated is asked again over TCP.
func (h *Handler) exchange(ctx context.Context, address string, query []byte) ([]byte, error) {
	for again := true; ; again = false {
		l, err := h.connect(ctx, address)
		if err != nil {
			return nil, err
		}
		reply, err := l.roundTrip(ctx, query, h.idle())
		if err == nil {
			if l.datagram() && reply[2]&0x02 != 0 {
				// The TCP conn of the server is the one of its host:port, as Upstreams names a server over TCP; should
				// it fail, the truncated reply still tells the client something.
				if full, err := h.exchange(ctx, l.up.Address, query); err == nil {
					return full, nil
				}
			}
			return reply, nil
		}
		if !again || ctx.Err() != nil {
			return nil, err
		}
		h.drop(address, l)
	}
}

// connect returns the link to address once its dial is back, starting one if h has none: the dial gets the values of ctx but outlasts it, as other flows wait for it too.
func (h *Handler) connect(ctx context.Context, address string) (*link, error) {
	h.mu.Lock()
	l := h.links[address]
	if l == nil {
		up, err := ParseUpstream(address)
		if err != nil {
			h.mu.Unlock()
			return nil, err
		}
		l = &link{up: up, dialled: make(chan struct{}), pending: make(map[uint16]chan []byte), down: make(chan struct{})}
		l.ctx, l.cancel = context.WithCancel(context.WithoutCancel(ctx))
		if h.links == nil {
			h.links = make(map[string]*link)
		}
		h.links[address] = l
		go h.run(address, l)
	}
	h.mu.Unlock()
	select {
	case <-l.dialled:
		return l, l.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// drop has the next message to address dial anew, if l is still the link there.
func (h *Handler) drop(address string, l *link) {
	h.mu.Lock()
	if h.links[address] == l {
		delete(h.links, address)
	}
	h.mu.Unlock()
}

// maxMessage is the longest DNS message, which the 2-byte length of a stream and a UDP datagram both bound.
const maxMessage = 0xffff

// run dials l, giving the dial IdleTimeout to come back, and hands each message read from its conn to the one awaiting it, until the conn fails or l ends; it then drops l and fails what it left unanswered.
func (h *Handler) run(address string, l *link) {
	defer l.cancel()
	l.conn, l.err = h.dial(l.ctx, l.up)
	if l.err != nil {
		h.drop(address, l)
		close(l.dialled)
		return
	}
	close(l.dialled)
	stop := context.AfterFunc(l.ctx, func() { l.conn.Close() })
	defer stop()
	defer l.conn.Close()
	defer func() {
		h.drop(address, l)
		l.mu.Lock()
		l.failed = true
		close(l.down)
		l.mu.Unlock()
	}()
	read := func() ([]byte, error) { return readFrame(l.conn) }
	if l.datagram() {
		buf := make([]byte, maxMessage)
		read = func() ([]byte, error) {
			n, err := l.conn.Read(buf)
			if err != nil {
				return nil, err
			}
			return append([]byte(nil), buf[:n]...), nil
		}
	}
	for {
		reply, err := read()
		if err != nil {
			return
		}
		if len(reply) < 12 {
			continue
		}
		id := binary.BigEndian.Uint16(reply)
		l.mu.Lock()
		awaiting := l.pending[id]
		delete(l.pending, id)
		l.mu.Unlock()
		if awaiting != nil {
			awaiting <- reply
		}
	}
}

// dial dials the conn to up, over TLS with its handshake done, on a goroutine of its own, so that neither the bound of IdleTimeout nor the end of ctx waits for a dialer that ignores its ctx; a conn that comes too late is closed.
func (h *Handler) dial(ctx context.Context, up Upstream) (net.Conn, error) {
	bounded, cancel := context.WithCancel(ctx)
	defer cancel()
	bound := time.AfterFunc(h.idle(), cancel)
	defer bound.Stop()
	type result struct {
		conn net.Conn
		err  error
	}
	done := make(chan result)
	go func() {
		// The conn keeps ctx, which a dialer may bind it to; only the wait for it is bounded.
		conn, err := h.open(ctx, up)
		if err == nil && up.TLS {
			tlsConn := tls.Client(conn, h.tlsConfig(up.ServerName))
			// The bound ends a handshake the server leaves hanging.
			if err = tlsConn.HandshakeContext(bounded); err != nil {
				conn.Close()
				err = fmt.Errorf("dns: tls to %s: %w", up.Address, err)
			} else {
				conn = tlsConn
			}
		}
		select {
		case done <- result{conn, err}:
		case <-bounded.Done():
			if err == nil {
				conn.Close()
			}
		}
	}()
	select {
	case r := <-done:
		return r.conn, r.err
	case <-bounded.Done():
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return nil, context.DeadlineExceeded
	}
}

// open opens the conn to up, with a ctx that carries up: a socket of ListenPacket for a server over UDP named by its IP
// address if there is ListenPacket and it has one for the server, a conn of DialContext otherwise.
func (h *Handler) open(ctx context.Context, up Upstream) (net.Conn, error) {
	ctx = context.WithValue(ctx, upstreamKey{}, up)
	if up.Network == "udp" && h.ListenPacket != nil {
		if server, err := netip.ParseAddrPort(up.Address); err == nil {
			conn, err := listenPeer(ctx, h.ListenPacket, addrport.Unmap(server))
			if !errors.Is(err, errors.ErrUnsupported) {
				return conn, err
			}
		}
	}
	return connwrap.DialOrZero(h.DialContext)(ctx, up.Network, up.Address)
}

type upstreamKey struct{}

// UpstreamOf returns the server that a [Handler] dials, or opens a socket of
// its ListenPacket for, with ctx, and whether ctx carries one: a dial or a
// listen that serves several servers can tell them apart by it, as to reach
// some of them by another path than the rest.
func UpstreamOf(ctx context.Context) (Upstream, bool) {
	up, ok := ctx.Value(upstreamKey{}).(Upstream)
	return up, ok
}

// tlsConfig is the configuration of a TLS conn to a server whose certificate is verified for serverName: TLSConfig, or
// else a minimum of TLS 1.2, with that ServerName and, unless TLSConfig has its own, a session cache the conns of h
// share, so that a conn dialled anew resumes the session of the one before.
func (h *Handler) tlsConfig(serverName string) *tls.Config {
	config := &tls.Config{MinVersion: tls.VersionTLS12}
	if h.TLSConfig != nil {
		config = h.TLSConfig.Clone()
	}
	config.ServerName = serverName
	if config.ClientSessionCache == nil {
		h.sessionsOnce.Do(func() { h.sessions = tls.NewLRUClientSessionCache(0) })
		config.ClientSessionCache = h.sessions
	}
	return config
}

// roundTrip sends message on the conn of l under an ID no message awaiting its reply there has, a write getting idle to pass, and returns the reply to it, under the ID of message, once it comes within ctx.
// Over UDP it sends message again each time its reply is late, see udpResend.
func (l *link) roundTrip(ctx context.Context, message []byte, idle time.Duration) ([]byte, error) {
	l.mu.Lock()
	if l.failed || len(l.pending) > 0xffff {
		l.mu.Unlock()
		return nil, errDown
	}
	// IDs go round, so that a reply coming after its message was given up finds its ID unused for long.
	for {
		l.next++
		if _, used := l.pending[l.next]; !used {
			break
		}
	}
	id, awaiting := l.next, make(chan []byte, 1)
	l.pending[id] = awaiting
	l.mu.Unlock()
	defer func() {
		l.mu.Lock()
		delete(l.pending, id)
		l.mu.Unlock()
	}()

	var out []byte
	if l.datagram() {
		out = append(make([]byte, 0, len(message)), message...)
		binary.BigEndian.PutUint16(out, id)
	} else {
		out = frame(message)
		binary.BigEndian.PutUint16(out[2:], id)
	}
	if err := l.write(out, idle); err != nil {
		if !l.datagram() {
			// A frame cut short leaves the conn of no use.
			l.cancel()
		}
		return nil, err
	}
	// resend stays nil over a stream, which loses no message.
	var resend <-chan time.Time
	var timer *time.Timer
	wait := udpResend
	if l.datagram() {
		timer = time.NewTimer(wait)
		defer timer.Stop()
		resend = timer.C
	}
	for {
		select {
		case reply := <-awaiting:
			copy(reply, message[:2])
			return reply, nil
		case <-l.down:
			return nil, errDown
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-resend:
			if err := l.write(out, idle); err != nil {
				return nil, err
			}
			wait *= 2
			timer.Reset(wait)
		}
	}
}

// write writes b, one message whole, to the conn of l, a write getting idle to pass.
func (l *link) write(b []byte, idle time.Duration) error {
	l.writing.Lock()
	defer l.writing.Unlock()
	// Bounds a write the upstream does not read; a conn without deadlines is left to the ctx of its dial.
	l.conn.SetWriteDeadline(time.Now().Add(idle))
	_, err := l.conn.Write(b)
	return err
}

// listenPeer opens a socket of listen for server as the conn a link asks it on over UDP, see peerConn.
func listenPeer(ctx context.Context, listen netflow.ListenPacketFunc, server netip.AddrPort) (net.Conn, error) {
	network := "udp4"
	if server.Addr().Is6() {
		network = "udp6"
	}
	packet, err := listen(ctx, network, ":0")
	if err != nil {
		return nil, err
	}
	return peerConn{PacketConn: packet, peer: server}, nil
}

// peerConn is a socket as the conn of its one peer, as a dialled UDP conn is: each Write goes to the peer in a datagram
// of its own, and each Read returns a datagram from the peer, those from anywhere else dropped.
type peerConn struct {
	net.PacketConn
	peer netip.AddrPort
}

func (c peerConn) Read(p []byte) (int, error) {
	for {
		n, from, err := c.ReadFrom(p)
		if err != nil {
			return n, err
		}
		if addrport.Of(from) == c.peer {
			return n, nil
		}
	}
}

func (c peerConn) Write(p []byte) (int, error) {
	return c.WriteTo(p, net.UDPAddrFromAddrPort(c.peer))
}

func (c peerConn) RemoteAddr() net.Addr { return net.UDPAddrFromAddrPort(c.peer) }
