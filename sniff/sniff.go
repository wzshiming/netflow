// Package sniff provides a [netflow.Handler] that finds the domain a flow is
// for in the first bytes its client sends, and has another handler serve the
// flow with that domain, as [netflow.Domain] returns it from its ctx: the
// server name of the TLS ClientHello or the Host of the HTTP/1 request of a
// TCP flow, and the server name of the QUIC ClientHello of a UDP session. The
// protocol of a TCP flow is told by its first bytes with package
// [github.com/wzshiming/cmux], and the protocols are read with the packages of
// [github.com/wzshiming/sni].
//
// A capture hands its handler the address a client dialled, not the name the
// client looked up to dial it. A Handler serves the flows of the capture
// before anything else does, so that every handler after it, those that log
// the flows of package flowlog and the [netflow.ServeMux] included, has the
// domain; a [netflow.DomainMux] dispatches the flows by it:
//
//	domains := netflow.NewDomainMux()
//	domains.Handle("example.com", &tcp.Handler{DialContext: direct})
//	domains.Handle("", &tcp.Handler{DialContext: proxied})
//
//	mux := netflow.NewServeMux()
//	mux.Handle("tcp", "", domains)
//	mux.Handle("udp", "", &udp.Handler{})
//	serve(ctx, &sniff.Handler{Handler: flowlog.Handler(mux, nil)})
//
// and the handlers pass the ctx on to what they dial with, so that a dial can
// name the domain in place of the address the client dialled:
//
//	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
//		if domain := netflow.Domain(ctx); domain != "" {
//			_, port, _ := net.SplitHostPort(address)
//			address = net.JoinHostPort(domain, port)
//		}
//		return d.DialContext(ctx, network, address)
//	}
//
// The Handler also tells the protocol of a flow by its first bytes, the
// [Protocol] that [ProtocolOf] returns from the ctx, for a handler to serve
// the flows of a protocol apart, or a rule to match them.
//
// The package registers nothing itself.
package sniff

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/wzshiming/cmux"
	"github.com/wzshiming/cmux/pattern"
	"github.com/wzshiming/sni"
	"github.com/wzshiming/sni/httpsni"
	"github.com/wzshiming/sni/quicsni"
	"github.com/wzshiming/sni/quicsni/quicid"
	"github.com/wzshiming/sni/tlssni"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/internal/addrport"
	"github.com/wzshiming/netflow/internal/connwrap"
	"github.com/wzshiming/netflow/internal/datagram"
	"github.com/wzshiming/netflow/internal/deadline"
	"github.com/wzshiming/netflow/internal/flowconn"
	"github.com/wzshiming/netflow/internal/positive"
)

var _ netflow.Handler = (*Handler)(nil)

// A Handler accepts a flow, reads what its client sends first until that
// tells the domain the client asked for, or that it tells none, and has
// Handler serve the flow, its ctx carrying the domain as [netflow.Domain]
// returns it.
//
// Of a TCP flow it finds the server name of a TLS ClientHello, or the Host of
// an HTTP/1 request; of a UDP session the server name of the ClientHello of a
// QUIC connection, which may take several datagrams, those the client sends
// to the target of the flow. A domain is no IP address. A flow of another
// protocol, one whose client does not send what tells within Timeout, and one
// whose first bytes or datagrams stop short of telling, are served without a
// domain. A UDP session goes by its first datagrams, its handler then serving
// its datagrams to every target with that domain.
//
// Handler is served the flows of other networks as they are, without a
// domain, and so are the flows a Handler sniffed already, as one before it
// did: their ctx carries the protocol and domain it found, and their conn
// replays what it read. A protocol whose server speaks first waits out the
// Timeout once, however many Handlers the flow passes. A Handler with a nil Handler rejects every flow. A Handler must not
// be copied after first use.
//
// # QUIC migration
//
// A client whose address changes, as QUIC lets it, carries its connection on
// in another UDP session, whose datagrams have short headers that tell no
// server name. The Handler learns the connection IDs that the servers choose
// in the sessions it found a domain of, in the long headers of the datagrams
// written to their clients, and the IDs the clients use in the datagrams
// they send, which may be those the server gave them after the handshake. It
// gives a session that begins with a short header the domain of the
// connection of its ID, as handler/quic, which a connection follows from
// session to session, needs it to be served by the same handler.
//
// A client that moves on purpose, rather than as its NAT binds it anew, goes
// on with an ID it never used before, which the server gave it encrypted. Its
// session goes by the domain of that ID if the server added it to QUICIDs, as
// that of package handler/quic does to its IDs, the same table; else it goes
// without a domain.
//
// The flow Handler is served has the network, target and client of the flow
// taken. Its accept returns the conn of the flow, which reads what was read
// already before the rest, so that Handler sees the flow from its first byte
// or datagram. The flow is accepted already, so its Reject cannot refuse it: a
// TCP flow is reset, where its conn can be, else closed, and a UDP session
// closed. Its other refusals can do no more, and do the same. Its conn
// passes on the methods of its network, the Reset of a TCP flow and the
// WriteICMPTo of a UDP session.
type Handler struct {
	// Handler serves the flows, with the domain found.
	Handler netflow.Handler

	// Timeout is how long the Handler waits for the client to send what
	// tells the domain. If zero or negative, it is 300 milliseconds. A
	// protocol whose server speaks first, as SSH and SMTP do, waits that
	// long before it is served, as [Unknown]; one whose client starts with
	// what tells its [Protocol], or tells it is none of them, is served at
	// once.
	Timeout time.Duration

	// QUICIDs keeps the connection IDs of the QUIC servers, with the
	// domains of their connections; nil keeps them in a table of the
	// Handler's own. Share it with the servers that choose the IDs, as the
	// Handler of package handler/quic does with its IDs, for a client that
	// moves on purpose to be followed: see QUIC migration above.
	QUICIDs *quicid.Table

	// ownIDs is the table of the IDs while QUICIDs is nil.
	ownIDs quicid.Table
}

// ServeFlow accepts the TCP or UDP flow f, finds its domain within Timeout
// and calls the Handler of h with the flow and a ctx that carries the domain.
// It closes the conn of the flow once that returns, resetting a TCP flow that
// Handler left unanswered. A flow a Handler sniffed already, whose ctx
// carries its protocol, it passes on as it is.
func (h *Handler) ServeFlow(ctx context.Context, f netflow.Flow) {
	if h.Handler == nil {
		f.Reject()
		return
	}
	if ProtocolOf(ctx) != "" {
		h.Handler.ServeFlow(ctx, f)
		return
	}
	var (
		conn net.Conn
		udp  netflow.UDPConn
		err  error
	)
	if uf, ok := netflow.AsUDP(f); ok {
		udp, err = uf.AcceptUDP()
		conn = udp
	} else if tf, ok := netflow.AsTCP(f); ok {
		conn, err = tf.AcceptTCP()
	} else {
		h.Handler.ServeFlow(ctx, f)
		return
	}
	if err != nil {
		return
	}
	defer conn.Close()
	var (
		protocol Protocol
		domain   string
		served   net.Conn
		reject   = conn.Close
	)
	stop := context.AfterFunc(ctx, func() { conn.SetReadDeadline(deadline.Passed) })
	if err := conn.SetReadDeadline(time.Now().Add(positive.Or(h.Timeout, 300*time.Millisecond))); err != nil {
		served = conn
	} else if udp != nil {
		protocol, domain, served = h.sniffQUIC(udp, f.Target())
	} else {
		protocol, domain, served = sniffTCP(conn)
		reject = func() error { return connwrap.Reset(conn) }
	}
	if !stop() {
		return
	}
	// A conn whose peer closed may refuse a deadline, and has nothing left to
	// read.
	conn.SetReadDeadline(time.Time{})
	if domain != "" {
		ctx = netflow.WithDomain(ctx, domain)
	}
	if protocol != "" {
		ctx = context.WithValue(ctx, protocolKey{}, protocol)
	}
	inner := flowconn.Accepted(f, served, func() { reject() })
	h.Handler.ServeFlow(ctx, inner)
	inner.Reject()
}

// sniffTCP reads conn until what it read tells its protocol and the domain the client asked for, or that it tells none, or its read deadline passes. It returns the protocol, [Unknown] for none, the domain, "" for none, and the conn that reads what was read before the rest.
func sniffTCP(conn net.Conn) (Protocol, string, net.Conn) {
	rec := &recorder{r: conn}
	protocol, domain := Unknown, ""
	h, prefix, err := tcpProtocols.Handler(rec)
	if p, ok := h.(*tcpProtocol); ok && err == nil {
		protocol = p.protocol
		if p.host != nil {
			host, err := p.host(io.MultiReader(bytes.NewReader(prefix), rec))
			if err == nil {
				domain = p.domain(host)
			}
		}
	}
	return protocol, domain, &replayConn{Conn: connwrap.Conn{Conn: conn}, sniffed: rec.data, err: rec.err}
}

// tcpProtocol is a protocol tcpProtocols tells by the first bytes of a connection, and how a domain is found in it.
type tcpProtocol struct {
	protocol Protocol
	// host reads the host the client asks for from the connection, its first bytes included; nil for a protocol that tells none.
	host func(io.Reader) (string, error)
	// domain returns the domain of the host, "" for none.
	domain func(host string) string
}

// ServeConn does nothing: tcpProtocols only tells the protocols apart.
func (*tcpProtocol) ServeConn(net.Conn) {}

// tcpProtocols tells TLS and HTTP/1 apart by the first bytes of a connection, reading no more of them than that takes, so that a connection of another protocol is served at once.
var tcpProtocols = func() *cmux.CMux {
	m := cmux.NewCMux()
	for _, p := range []*tcpProtocol{
		{protocol: TLS, host: tlssni.Host, domain: domainName},
		{protocol: HTTP, host: httpsni.Host, domain: hostDomain},
		{protocol: HTTP2},
		{protocol: SSH},
		{protocol: SOCKS4},
		{protocol: SOCKS5},
	} {
		m.HandlePrefix(p, pattern.Pattern[string(p.protocol)]...)
	}
	return m
}()

// recorder keeps what it reads from r, and the first error of a read other than that of a deadline.
type recorder struct {
	r    io.Reader
	data []byte
	err  error
}

func (rec *recorder) Read(p []byte) (int, error) {
	n, err := rec.r.Read(p)
	rec.data = append(rec.data, p[:n]...)
	if err != nil && rec.err == nil && !errors.Is(err, os.ErrDeadlineExceeded) {
		rec.err = err
	}
	return n, err
}

// replayConn reads sniffed, then err if not nil, before what its conn reads.
type replayConn struct {
	connwrap.Conn
	sniffed []byte
	err     error
}

func (c *replayConn) Read(p []byte) (int, error) {
	if len(c.sniffed) > 0 {
		n := copy(p, c.sniffed)
		c.sniffed = c.sniffed[n:]
		return n, nil
	}
	if c.err != nil {
		err := c.err
		c.err = nil
		return 0, err
	}
	return c.Conn.Read(p)
}

// WriteTo writes the bytes sniffed, then what the conn reads, with its WriteTo if it has one.
func (c *replayConn) WriteTo(w io.Writer) (int64, error) {
	var written int64
	for len(c.sniffed) > 0 {
		n, err := w.Write(c.sniffed)
		written += int64(n)
		c.sniffed = c.sniffed[n:]
		if err != nil {
			return written, err
		}
	}
	if c.err != nil {
		err := c.err
		c.err = nil
		if err == io.EOF {
			err = nil
		}
		return written, err
	}
	n, err := c.Conn.WriteTo(w)
	return written + n, err
}

// sniffQUIC reads the datagrams of the session conn, whose PacketConn is pc, until those to target tell the server name of a QUIC ClientHello, or that they tell none, or its read deadline passes. A first datagram with a short header carries on a connection that another session began, as a client whose address changed sends it: the domain is that of the connection, if its connection ID is one the server chose in a session sniffed before. It returns the protocol, [QUIC] for a ClientHello, even one without a server name, or a connection followed, else [Unknown], the domain, "" for none, and the conn that reads the datagrams read before the rest.
func (h *Handler) sniffQUIC(conn netflow.UDPConn, target netip.AddrPort) (Protocol, string, net.Conn) {
	rec := &datagramRecorder{pc: conn, target: target}
	host, err := quicsni.Host(rec)
	protocol, domain := Unknown, domainName(host)
	if err == nil || errors.Is(err, sni.ErrNotFound) {
		protocol = QUIC
	}
	if err != nil {
		domain = ""
		if first := rec.first(); first != nil {
			domain = h.quicIDs().Lookup(target, first)
		}
		if domain != "" {
			protocol = QUIC
		}
	}
	replayed := &replayPacketConn{UDPConn: conn, queued: rec.datagrams, wait: datagram.Waiter(conn)}
	if domain == "" {
		return protocol, "", replayed
	}
	return protocol, domain, &learningConn{replayPacketConn: replayed, ids: h.quicIDs(), domain: domain, target: target}
}

// recorded is a datagram of a session and the target its client sent it to.
type recorded struct {
	payload []byte
	addr    net.Addr
}

// datagramRecorder reads, one by one, the datagrams the client of its session sends to target, keeping those and the datagrams to other targets.
type datagramRecorder struct {
	pc        net.PacketConn
	target    netip.AddrPort
	datagrams []recorded
}

func (rec *datagramRecorder) Read(p []byte) (int, error) {
	for {
		n, addr, err := rec.pc.ReadFrom(p)
		if err != nil {
			return 0, err
		}
		rec.datagrams = append(rec.datagrams, recorded{slices.Clone(p[:n]), addr})
		if udp, ok := addr.(*net.UDPAddr); ok && udp.AddrPort() == rec.target {
			return n, nil
		}
	}
}

// first returns the first datagram read to the target, nil if none.
func (rec *datagramRecorder) first() []byte {
	for _, d := range rec.datagrams {
		if udp, ok := d.addr.(*net.UDPAddr); ok && udp.AddrPort() == rec.target {
			return d.payload
		}
	}
	return nil
}

// replayPacketConn is the conn of a session that reads the datagrams queued before those of the session.
type replayPacketConn struct {
	netflow.UDPConn

	// wait waits for a datagram of the session, nil if it cannot.
	wait func() error

	mu     sync.Mutex
	queued []recorded
}

var _ netflow.UDPConn = (*replayPacketConn)(nil)

// WaitRead returns at once while datagrams are queued, and else waits for one
// of the session, see
// [github.com/wzshiming/netflow/capture.Session.WaitRead]; it returns
// [errors.ErrUnsupported] if the session cannot wait.
func (c *replayPacketConn) WaitRead() error {
	if c.wait == nil {
		return errors.ErrUnsupported
	}
	c.mu.Lock()
	queued := len(c.queued) > 0
	c.mu.Unlock()
	if queued {
		return nil
	}
	return c.wait()
}

// ReadFrom returns the next datagram queued, else the next of the session.
func (c *replayPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	c.mu.Lock()
	if len(c.queued) > 0 {
		d := c.queued[0]
		c.queued = c.queued[1:]
		c.mu.Unlock()
		return copy(b, d.payload), d.addr, nil
	}
	c.mu.Unlock()
	return c.UDPConn.ReadFrom(b)
}

// ReadFromAddrPort is ReadFrom with the target as an AddrPort.
func (c *replayPacketConn) ReadFromAddrPort(b []byte) (int, netip.AddrPort, error) {
	c.mu.Lock()
	if len(c.queued) > 0 {
		d := c.queued[0]
		c.queued = c.queued[1:]
		c.mu.Unlock()
		return copy(b, d.payload), addrport.Of(d.addr), nil
	}
	c.mu.Unlock()
	return addrport.ReadFrom(c.UDPConn, b)
}

// WriteToAddrPort writes with the session, see [addrport.WriteTo].
func (c *replayPacketConn) WriteToAddrPort(b []byte, addr netip.AddrPort) (int, error) {
	return addrport.WriteTo(c.UDPConn, b, addr)
}

// Read returns the payload of the datagram ReadFrom would.
func (c *replayPacketConn) Read(b []byte) (int, error) {
	n, _, err := c.ReadFrom(b)
	return n, err
}
