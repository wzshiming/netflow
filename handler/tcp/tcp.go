// Package tcp provides a [netflow.Handler] that relays a TCP flow to its
// target, passing half-closes on between the two connections.
//
// Register a [Handler] on a [netflow.ServeMux] for the "tcp" network; the
// package registers nothing itself:
//
//	mux.Handle("tcp", "", &tcp.Handler{DialContext: d.DialContext})
//
// # Optional interfaces
//
// A Handler relays between the conn of the flow and the conn it dialled. If a
// conn has a method
//
//	CloseWrite() error
//
// as a [*net.TCPConn] has, the end of the other direction is passed on to it
// with that method, and the flow goes on in the direction left open. Without it
// the flow ends with the direction that ends first.
//
// While both directions are open, what is read from a [*net.TCPConn] or a
// [*net.UnixConn] is copied with [io.Copy], which moves the bytes inside the
// kernel where it can. A conn that wraps such a socket, and passes its reads,
// deadlines and copies on to it, tells so with a method
//
//	RelayConn() net.Conn
//
// that returns the conn it wraps, and is then copied the same way. The conns of
// package flowlog and of package relay have it.
package tcp

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/idle"
	"github.com/wzshiming/netflow/internal/connwrap"
	"github.com/wzshiming/netflow/internal/deadline"
	"github.com/wzshiming/netflow/internal/positive"
)

var _ netflow.Handler = (*Handler)(nil)

// A Handler serves a TCP flow by dialling its target and passing the bytes of
// the two connections into each other. It rejects the flows of other networks.
//
// The zero value is a Handler that dials with the zero [net.Dialer].
type Handler struct {
	// DialContext dials the target of a flow, with network "tcp". Its ctx
	// carries the client of the flow, as [netflow.ClientAddr] returns it.
	// If nil, the target is dialled with the zero [net.Dialer].
	DialContext netflow.DialFunc

	// HalfCloseTimeout is how long a flow may last without a byte in the
	// direction a half-close left open. If zero or negative, it is 60
	// seconds.
	HalfCloseTimeout time.Duration
}

// ServeFlow dials the target of f before accepting it, so that a failed dial
// refuses the client as the target or the path to it refused the dial, as
// [netflow.RefuseFor] does: a refused connection resets the client, an ICMP
// error is sent it, and a dial that timed out drops the flow. A DialContext
// that goes through a proxy tells an ICMP error by returning an
// [netflow.ICMPError]. It then relays, passing half-closes on, until both
// directions ended, ctx ends or HalfCloseTimeout passes, and closes both conns.
// A conn that fails with a reset, as [netflow.IsReset] tells, has the other
// reset too, with the Reset of the conn of f, see [netflow.TCPConn], or as the
// conn dialled can be: what the target ends with, the client ends with, and the
// other way round.
func (h *Handler) ServeFlow(ctx context.Context, f netflow.Flow) {
	tf, ok := netflow.AsTCP(f)
	if !ok {
		f.Reject()
		return
	}
	remote, err := connwrap.DialOrZero(h.DialContext)(netflow.WithClientAddr(ctx, net.TCPAddrFromAddrPort(f.Client())), "tcp", f.Target().String())
	if err != nil {
		netflow.RefuseFor(f, err)
		return
	}
	conn, err := tf.AcceptTCP()
	if err != nil {
		remote.Close()
		return
	}
	tunnel(ctx, conn, remote, h.halfCloseIdle())
}

func (h *Handler) halfCloseIdle() time.Duration {
	return positive.Or(h.HalfCloseTimeout, 60*time.Second)
}

// bufferSize is the size of the buffers of a direction that copies in bulk, and smallBufferSize of one that waits.
const (
	bufferSize      = 32 << 10
	smallBufferSize = 2 << 10
)

var (
	bufferPool      = sync.Pool{New: func() any { return new([bufferSize]byte) }}
	smallBufferPool = sync.Pool{New: func() any { return new([smallBufferSize]byte) }}
)

// tunnel pipes a and b into each other, passing an ended direction on with CloseWrite, and closes both once done, when ctx ends, or once the direction left open forwards nothing for idleFor.
//
// While both directions are open nothing has to watch their bytes, and a direction that reads from a socket copies with io.Copy, which moves the bytes inside the kernel where it can: with splice(2) between TCP connections on Linux. Once the other direction ended its bytes have to be watched for the idle, a read deadline interrupts its copy then and it goes on counting.
func tunnel(ctx context.Context, a, b net.Conn, idleFor time.Duration) {
	closeBoth := func() {
		a.Close()
		b.Close()
	}
	// A conn is closed once: one closed already resets nothing.
	resetBoth := sync.OnceFunc(func() {
		connwrap.Reset(a)
		connwrap.Reset(b)
	})
	defer closeBoth()
	stop := context.AfterFunc(ctx, closeBoth)
	defer stop()
	var (
		mu sync.Mutex
		// ended is set once a direction ended, touchIdle and stopIdle once the other goes on alone.
		ended     bool
		touchIdle func()
		stopIdle  func() bool
	)
	touch := func() {
		mu.Lock()
		defer mu.Unlock()
		if touchIdle != nil {
			touchIdle()
		}
	}
	// run copies d, and acts on its end for other.
	run := func(d, other *direction) {
		d.copy(touch)
		mu.Lock()
		first := !ended
		ended = true
		if first && d.halfClosed && !d.reset {
			touchIdle, stopIdle = idle.After(idleFor, closeBoth)
		}
		mu.Unlock()
		switch {
		case d.reset:
			resetBoth()
		case !first:
		case d.halfClosed:
			other.watch()
		default:
			closeBoth()
		}
	}
	ab, ba := newDirection(b, a), newDirection(a, b)
	var group sync.WaitGroup
	group.Go(func() { run(ab, ba) })
	// The goroutine of the flow copies the other direction: a flow takes two, not a third that waits for them.
	run(ba, ab)
	group.Wait()
	if stopIdle != nil {
		stopIdle()
	}
}

// direction copies what src reads to dst.
type direction struct {
	dst, src net.Conn
	// fast copies without counting until watch: src is a socket whose read a deadline interrupts and leaves as it was.
	fast bool
	// watched is set by watch before it interrupts the copy.
	watched atomic.Bool
	// halfClosed is set once the copy ended and passed the end on to dst.
	halfClosed bool
	// reset is set once the copy ended as a conn was reset.
	reset bool
}

func newDirection(dst, src net.Conn) *direction {
	return &direction{dst: dst, src: src, fast: interruptible(src)}
}

// copy copies until src ends or a conn fails, and passes the end of src on to dst.
func (d *direction) copy(touch func()) {
	var err error
	if d.fast {
		_, err = io.Copy(d.dst, d.src)
		if d.watched.Load() && errors.Is(err, os.ErrDeadlineExceeded) {
			err = d.src.SetReadDeadline(time.Time{})
			if err == nil {
				err = d.count(touch)
			}
		}
	} else {
		err = d.count(touch)
	}
	if closer, ok := d.dst.(interface{ CloseWrite() error }); ok && err == nil {
		d.halfClosed = closer.CloseWrite() == nil
	}
	d.reset = netflow.IsReset(err)
}

// count copies through pooled buffers, calling touch after each write that forwarded bytes.
//
// It waits for the next bytes with a small buffer, which is all a direction holds that has nothing to copy, as most of
// those open have at any time, and copies in bulk through a large one: from a read that filled the small one until one
// that would leave most of the large one empty.
//
// Only the Read of src is used: a WriteTo, which *net.TCPConn has, would copy past the writes that touch.
func (d *direction) count(touch func()) error {
	small := smallBufferPool.Get().(*[smallBufferSize]byte)
	defer smallBufferPool.Put(small)
	var large *[bufferSize]byte
	release := func() {
		if large != nil {
			bufferPool.Put(large)
			large = nil
		}
	}
	defer release()
	buf := small[:]
	for {
		n, readErr := d.src.Read(buf)
		if n > 0 {
			wrote, err := d.dst.Write(buf[:n])
			if wrote > 0 {
				touch()
			}
			if err != nil {
				return err
			}
			if wrote != n {
				return io.ErrShortWrite
			}
		}
		if readErr == io.EOF {
			return nil
		}
		if readErr != nil {
			return readErr
		}
		switch {
		case large == nil && n == len(small):
			large = bufferPool.Get().(*[bufferSize]byte)
			buf = large[:]
		case large != nil && n < bufferSize/2:
			release()
			buf = small[:]
		}
	}
}

// watch has a copy that does not count go on counting: the deadline interrupts its read, between two writes.
func (d *direction) watch() {
	if !d.fast {
		return
	}
	d.watched.Store(true)
	_ = d.src.SetReadDeadline(deadline.Passed)
}

// interruptible reports whether c is a socket of the standard library, or a
// wrapper that passes its reads, deadlines and copies on to one: a read
// deadline interrupts the read of such a socket and leaves it as it was, the
// next read goes on where the last one stopped. A conn of another kind may be
// left broken, crypto/tls leaves its conn so, or have no deadlines at all.
func interruptible(c net.Conn) bool {
	for range connwrap.MaxWrappers {
		switch conn := c.(type) {
		case *net.TCPConn, *net.UnixConn:
			return true
		case interface{ RelayConn() net.Conn }:
			c = conn.RelayConn()
		default:
			return false
		}
	}
	return false
}
