// Package sniff provides a [netflow.Handler] that finds the domain a TCP flow
// is for in the first bytes its client sends, the server name of a TLS
// ClientHello or the Host of an HTTP request, and has another handler serve
// the flow with that domain, as [netflow.Domain] returns it from its ctx.
//
// A capture hands its handler the address a client dialled, not the name the
// client looked up to dial it. A [netflow.DomainMux] dispatches the flows by
// the name a Handler finds:
//
//	domains := netflow.NewDomainMux()
//	domains.Handle("example.com", &tcp.Handler{DialContext: direct})
//	domains.Handle("", &tcp.Handler{DialContext: proxied})
//
//	sniffed := &sniff.Handler{Handler: domains}
//	mux.Handle("tcp", ":443", sniffed)
//	mux.Handle("tcp", ":80", sniffed)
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
// The package registers nothing itself.
package sniff

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"time"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/capture"
	"github.com/wzshiming/netflow/internal/connwrap"
	"github.com/wzshiming/netflow/internal/positive"
)

var _ netflow.Handler = (*Handler)(nil)

// maxSniff bounds how many bytes a Handler reads to find a domain: a TLS
// record carries at most 16 KiB, and a ClientHello fits in one.
const maxSniff = 16<<10 + 5

// A Handler accepts a TCP flow, reads the first bytes its client sends until
// they tell the domain the client asked for, or that they tell none, and has
// Handler serve the flow, its ctx carrying the domain as [netflow.Domain]
// returns it. It finds the server name of a TLS ClientHello and the Host of an
// HTTP/1 request, which is no IP address; a flow of another protocol, one
// whose client sends nothing within Timeout, and one whose first bytes stop
// short of telling, are served without a domain.
//
// Handler is served the flows of other networks as they are, without a
// domain. A Handler with a nil Handler rejects every flow.
//
// The flow Handler is served has the network, target and client of the flow
// taken. Its Accept returns the conn of the flow, which reads the bytes
// already read before the rest, so that Handler sees the connection from its
// first byte. The flow is accepted already, so its Reject cannot refuse the
// connection: it resets it, where the conn of the flow can, else closes it.
type Handler struct {
	// Handler serves the flows, with the domain found.
	Handler netflow.Handler

	// Timeout is how long the Handler waits for the client to send the
	// bytes that tell the domain. If zero or negative, it is 300
	// milliseconds. A protocol whose server speaks first, as SSH and SMTP
	// do, waits that long before it is served: register a Handler for the
	// ports of the protocols it finds a domain in.
	Timeout time.Duration
}

// ServeFlow accepts the TCP flow f, finds its domain within Timeout and calls
// the Handler of h with the flow and a ctx that carries the domain. It closes
// the conn of the flow once that returns, resetting it if Handler left the
// flow unanswered.
func (h *Handler) ServeFlow(ctx context.Context, f netflow.Flow) {
	if h.Handler == nil {
		f.Reject()
		return
	}
	if f.Network() != "tcp" {
		h.Handler.ServeFlow(ctx, f)
		return
	}
	conn, err := f.Accept()
	if err != nil {
		return
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.SetReadDeadline(aLongTimeAgo) })
	domain, sniffed, err := sniff(conn, time.Now().Add(positive.Or(h.Timeout, 300*time.Millisecond)))
	if !stop() {
		return
	}
	// A conn whose peer closed may refuse a deadline, and has nothing left to read.
	conn.SetReadDeadline(time.Time{})
	if domain != "" {
		ctx = netflow.WithDomain(ctx, domain)
	}
	replayed := &replayConn{Conn: connwrap.Conn{Conn: conn}, sniffed: sniffed, err: err}
	inner := capture.NewFlow(f.Network(), f.Target(), f.Client(),
		func() (net.Conn, error) { return replayed, nil },
		func() { reset(conn) })
	h.Handler.ServeFlow(ctx, inner)
	inner.Reject()
}

// aLongTimeAgo is a deadline that has passed.
var aLongTimeAgo = time.Unix(1, 0)

// reset closes conn so that its peer is reset, where conn has SetLinger, as a [*net.TCPConn] has.
func reset(conn net.Conn) {
	if l, ok := conn.(interface{ SetLinger(int) error }); ok {
		l.SetLinger(0)
	}
	conn.Close()
}

// sniff reads conn until deadline, or until what it read tells the domain the client asked for or that it tells none. It returns the domain, "" for none, the bytes read, and the error of the read that ended it, other than that of the deadline.
func sniff(conn net.Conn, deadline time.Time) (string, []byte, error) {
	if err := conn.SetReadDeadline(deadline); err != nil {
		return "", nil, nil
	}
	buf := make([]byte, 0, 1024)
	for {
		if len(buf) == cap(buf) {
			if len(buf) >= maxSniff {
				return "", buf, nil
			}
			buf = append(buf, make([]byte, min(cap(buf), maxSniff-len(buf)))...)[:len(buf)]
		}
		n, err := conn.Read(buf[len(buf):cap(buf)])
		buf = buf[:len(buf)+n]
		if n > 0 {
			domain, done := parse(buf)
			if done {
				return domain, buf, nil
			}
		}
		if err != nil {
			if errors.Is(err, os.ErrDeadlineExceeded) {
				err = nil
			}
			return "", buf, err
		}
	}
}

// parse returns the domain the first bytes of a connection, b, tell and true, or "" and true if they tell none, or false while more of them could tell.
func parse(b []byte) (string, bool) {
	switch {
	case b[0] == recordTypeHandshake:
		return parseTLS(b)
	case 'A' <= b[0] && b[0] <= 'Z':
		return parseHTTP(b)
	}
	return "", true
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
