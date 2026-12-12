package netem

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wzshiming/netflow/internal/datagram"
	"github.com/wzshiming/netflow/internal/deadline"
)

// lingerTimeout bounds how long what is on the way to the client is delivered once the handler is done.
const lingerTimeout = 30 * time.Second

// streamBuffer is how many bytes of a stream are read at once from the conn of a flow.
const streamBuffer = 32 << 10

type closeWriter interface{ CloseWrite() error }

// conn is the conn of a flow through a link: what the client sends comes in on in, read by the handler, what the handler writes goes out on out to the client. A pump each way passes them on between the links and under, the conn of the flow.
type conn struct {
	under net.Conn
	// packet is under as a net.PacketConn, if it is one, which the datagrams of a UDP session are read from and written to with their addresses.
	packet net.PacketConn
	stream bool

	in, out         *link
	readDL, writeDL deadline.Deadline
	closed          atomic.Bool
	// outDone is closed once the pump out ended, all that went out delivered.
	outDone chan struct{}
	pumps   sync.WaitGroup
}

func newConn(under net.Conn, stream bool, in, out *link) *conn {
	c := &conn{under: under, stream: stream, in: in, out: out, outDone: make(chan struct{})}
	if !stream {
		c.packet, _ = under.(net.PacketConn)
	}
	c.pumps.Go(c.pumpIn)
	c.pumps.Go(c.pumpOut)
	return c
}

// exposed returns c with the methods the conn of its flow has: CloseWrite for tcp, those of a net.PacketConn for udp.
func (c *conn) exposed() net.Conn {
	switch {
	case c.stream:
		return streamConn{c}
	case c.packet != nil:
		return packetConn{c}
	default:
		return c
	}
}

// pumpIn sends what under reads on in, and shuts in with the error that ended the reads.
func (c *conn) pumpIn() {
	if c.stream {
		buf := make([]byte, streamBuffer)
		for {
			n, err := c.under.Read(buf)
			if n > 0 {
				if _, werr := c.in.write(buf[:n], nil); werr != nil {
					return
				}
			}
			if err != nil {
				c.in.shut(err)
				return
			}
		}
	}
	buf := datagram.Get()
	defer datagram.Put(buf)
	for {
		var (
			n    int
			addr net.Addr
			err  error
		)
		if c.packet != nil {
			n, addr, err = c.packet.ReadFrom(buf[:])
		} else {
			n, err = c.under.Read(buf[:])
		}
		if err != nil {
			c.in.shut(err)
			return
		}
		if c.in.send(buf[:n], addr) != nil {
			return
		}
	}
}

// pumpOut writes what falls due on out to under, passing the end of a stream on with CloseWrite. A stream that fails to write closes out; a datagram that fails is lost alone, unless under is closed.
func (c *conn) pumpOut() {
	defer close(c.outDone)
	var buf []byte
	if c.stream {
		buf = make([]byte, streamBuffer)
	} else {
		b := datagram.Get()
		defer datagram.Put(b)
		buf = b[:]
	}
	for {
		n, addr, err := c.out.read(buf, nil)
		if err != nil {
			if err == io.EOF {
				if cw, ok := c.under.(closeWriter); ok {
					cw.CloseWrite()
				}
			}
			return
		}
		if addr != nil && c.packet != nil {
			_, err = c.packet.WriteTo(buf[:n], addr)
		} else {
			_, err = c.under.Write(buf[:n])
		}
		if err != nil && (c.stream || errors.Is(err, net.ErrClosed)) {
			c.out.close()
			return
		}
	}
}

// finish closes c once its handler is done, delivers what is on the way to the client, for at most lingerTimeout or until ctx ends, and then closes under and waits for the pumps.
func (c *conn) finish(ctx context.Context) {
	c.Close()
	timer := time.NewTimer(lingerTimeout)
	defer timer.Stop()
	select {
	case <-c.outDone:
	case <-ctx.Done():
	case <-timer.C:
	}
	c.out.close()
	c.under.Close()
	c.pumps.Wait()
}

// Read reads what the client sent once it arrives: bytes in order from a stream, a datagram whole from a session.
func (c *conn) Read(b []byte) (int, error) {
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	n, _, err := c.in.read(b, c.readDL.Wait())
	return n, err
}

// Write sends b to the client: a stream returns once b left, a datagram at once.
func (c *conn) Write(b []byte) (int, error) {
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	if c.stream {
		return c.out.write(b, c.writeDL.Wait())
	}
	if err := c.out.send(b, nil); err != nil {
		return 0, err
	}
	return len(b), nil
}

// Close drops what the client sent and the handler did not read, and has what the handler sent delivered still.
func (c *conn) Close() error {
	if c.closed.Swap(true) {
		return net.ErrClosed
	}
	c.in.close()
	c.out.shut(io.EOF)
	return nil
}

func (c *conn) LocalAddr() net.Addr  { return c.under.LocalAddr() }
func (c *conn) RemoteAddr() net.Addr { return c.under.RemoteAddr() }

func (c *conn) SetDeadline(t time.Time) error {
	c.readDL.Set(t)
	c.writeDL.Set(t)
	return nil
}

func (c *conn) SetReadDeadline(t time.Time) error {
	c.readDL.Set(t)
	return nil
}

func (c *conn) SetWriteDeadline(t time.Time) error {
	c.writeDL.Set(t)
	return nil
}

// streamConn is the conn of a tcp flow through a link.
type streamConn struct{ *conn }

// CloseWrite ends the stream to the client once what was written before it is delivered, if the conn of the flow can half-close.
func (c streamConn) CloseWrite() error {
	if _, ok := c.under.(closeWriter); !ok {
		return errors.ErrUnsupported
	}
	if c.closed.Load() {
		return net.ErrClosed
	}
	c.out.shut(io.EOF)
	return nil
}

// packetConn is the conn of a udp flow through a link.
type packetConn struct{ *conn }

// ReadFrom reads a datagram the client sent once it arrives, with the target the client sent it to.
func (c packetConn) ReadFrom(b []byte) (int, net.Addr, error) {
	if c.closed.Load() {
		return 0, nil, net.ErrClosed
	}
	return c.in.read(b, c.readDL.Wait())
}

// WriteTo sends b to the client as a datagram from addr.
func (c packetConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	if err := c.out.send(b, addr); err != nil {
		return 0, err
	}
	return len(b), nil
}
