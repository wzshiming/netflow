package netflow

import (
	"context"
	"io"
	"net"
	"sync"
)

var (
	_ Handler      = (*Listener)(nil)
	_ net.Listener = (*Listener)(nil)
)

// A Listener is a [Handler] whose flows a server accepts as the conns of a
// [net.Listener]. Register it on a [ServeMux] and serve it:
//
//	l := netflow.NewListener()
//	mux.Handle("tcp", ":80", l)
//	go http.Serve(l, handler)
//
// or, for HTTPS, with srv.ServeTLS(l, certFile, keyFile).
//
// An accepted conn is the one [Flow.Accept] returns, its RemoteAddr the client
// of the flow and its LocalAddr the target the client dialled: for tcp a conn
// with CloseWrite, for udp also a [net.PacketConn], for icmp the echo session.
// A tcp conn that is an [io.ReaderFrom], as a [*net.TCPConn] is, is accepted as
// one, and as an [io.WriterTo]: a server then copies into it as into the conn
// of the flow itself, net/http sending a file with sendfile(2) on Linux.
//
// The flow lasts until its conn is closed, by the server or, as the ctx of the
// flow ends, by the Listener. A flow waits to be accepted for as long as its
// capture lets it stay unanswered, so one registered on a Listener nobody
// serves is rejected as that ends; a flow arriving after Close is rejected at
// once.
//
// A Listener must be created with [NewListener].
type Listener struct {
	flows     chan *listenerFlow
	closed    chan struct{}
	closeOnce sync.Once
}

// listenerFlow is a flow waiting for an Accept, which answers with its conn, or nil if the flow could not be accepted.
type listenerFlow struct {
	flow Flow
	conn chan *listenerConn
}

// NewListener returns a new [Listener] with no flows, to register on a
// [ServeMux].
func NewListener() *Listener {
	return &Listener{flows: make(chan *listenerFlow), closed: make(chan struct{})}
}

// ServeFlow hands f to a call of Accept and returns once the conn that call
// returned is closed, closing it itself as ctx ends.
func (l *Listener) ServeFlow(ctx context.Context, f Flow) {
	select {
	case <-l.closed:
		f.Reject()
		return
	default:
	}
	waiting := &listenerFlow{flow: f, conn: make(chan *listenerConn, 1)}
	select {
	case l.flows <- waiting:
	case <-l.closed:
		f.Reject()
		return
	case <-ctx.Done():
		return
	}
	c := <-waiting.conn
	if c == nil {
		return
	}
	select {
	case <-c.closed:
	case <-ctx.Done():
		c.Close()
	}
}

// Accept waits for the next flow, accepts it and returns its conn. A flow that
// cannot be accepted any more is skipped. After Close, Accept returns
// [net.ErrClosed].
func (l *Listener) Accept() (net.Conn, error) {
	for {
		select {
		case <-l.closed:
			return nil, net.ErrClosed
		default:
		}
		select {
		case waiting := <-l.flows:
			conn, err := waiting.flow.Accept()
			if err != nil {
				waiting.conn <- nil
				continue
			}
			c := &listenerConn{Conn: conn, closed: make(chan struct{})}
			waiting.conn <- c
			_, packet := conn.(net.PacketConn)
			_, closeWrite := conn.(closeWriter)
			_, readerFrom := conn.(io.ReaderFrom)
			switch {
			case packet:
				return listenerPacketConn{c}, nil
			case closeWrite && readerFrom:
				return listenerCopyConn{listenerCloseWriteConn{c}}, nil
			case closeWrite:
				return listenerCloseWriteConn{c}, nil
			}
			return c, nil
		case <-l.closed:
			return nil, net.ErrClosed
		}
	}
}

// Close closes the Listener. Any blocked Accept returns [net.ErrClosed], and
// the flows not yet accepted, as those that follow, are rejected. The conns
// already accepted stay open. Close always returns nil.
func (l *Listener) Close() error {
	l.closeOnce.Do(func() { close(l.closed) })
	return nil
}

// Addr returns a placeholder address, as the Listener has none of its own: the
// LocalAddr of each conn is the target its client dialled.
func (l *Listener) Addr() net.Addr { return listenerAddr{} }

type listenerAddr struct{}

func (listenerAddr) Network() string { return "netflow" }
func (listenerAddr) String() string  { return "netflow" }

// listenerConn is a flow's conn that tells when it was closed.
type listenerConn struct {
	net.Conn
	closed    chan struct{}
	closeOnce sync.Once
	closeErr  error
}

func (c *listenerConn) Close() error {
	c.closeOnce.Do(func() {
		c.closeErr = c.Conn.Close()
		close(c.closed)
	})
	return c.closeErr
}

type closeWriter interface{ CloseWrite() error }

// listenerCloseWriteConn passes on the CloseWrite of a tcp flow's conn.
type listenerCloseWriteConn struct{ *listenerConn }

func (c listenerCloseWriteConn) CloseWrite() error { return c.Conn.(closeWriter).CloseWrite() }

// listenerCopyConn also passes on the copies of a tcp flow's conn that is an io.ReaderFrom, which those of a listenerCloseWriteConn, having neither method, would not reach: io.Copy between two sockets then moves the bytes inside the kernel, with sendfile(2) or splice(2) on Linux.
type listenerCopyConn struct{ listenerCloseWriteConn }

// ReadFrom writes what r reads to the client with the ReadFrom of the conn.
func (c listenerCopyConn) ReadFrom(r io.Reader) (int64, error) { return io.Copy(c.Conn, r) }

// WriteTo writes what the client sends to w with the WriteTo of the conn, if it has one.
func (c listenerCopyConn) WriteTo(w io.Writer) (int64, error) { return io.Copy(w, c.Conn) }

// listenerPacketConn passes on the ReadFrom and WriteTo of a udp session's conn.
type listenerPacketConn struct{ *listenerConn }

func (c listenerPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	return c.Conn.(net.PacketConn).ReadFrom(b)
}

func (c listenerPacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	return c.Conn.(net.PacketConn).WriteTo(b, addr)
}
