package udp

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/internal/positive"
)

// ProxiedOptions tune the sockets of [Proxied]; the zero value lets the first
// dial of each session decide whether it is relayed full cone.
type ProxiedOptions struct {
	// Symmetric dials one conn per destination even when the first conn
	// could address any, as a dialer whose conns are full cone but whose
	// way out keeps one mapping per destination asks for.
	Symmetric bool

	// IdleTimeout is how long the conn of a destination is kept without a
	// datagram either way to it; the next datagram dials it again. If zero
	// or negative, it is 60 seconds.
	IdleTimeout time.Duration

	// QueueSize is how many datagrams a destination holds while its conn is
	// dialled; more are dropped. If zero or negative, it is 64.
	QueueSize int

	// FailTimeout is how long a failed dial is answered with its error
	// instead of dialled again: that of the first dial for every destination
	// until one dial succeeds, that of each destination after. If zero or
	// negative, it is 1 second.
	FailTimeout time.Duration
}

// Proxied returns a listener whose sockets send the datagrams of a session
// through conns dialled with dialer, network "udp", and receive their replies:
// for a dialer through a proxy, that relays a UDP session as it relays a TCP
// connection.
//
// A socket dials nothing until its first datagram, and that first dial decides
// how it is relayed. A conn that is a [net.PacketConn] and no connected
// [*net.UDPConn], as the UDP association of a SOCKS5 proxy is, can address any
// destination: the socket is then full cone, sending every datagram through
// that conn and receiving every reply it gets, from any source. Any other conn
// reaches its destination alone: the socket then dials a conn per destination
// at its first datagram, without delaying those to others, and holds the
// datagrams sent to it while it dials, QueueSize at most, to send them in
// order once it is dialled. A reply comes from the destination of its conn,
// a [*net.UDPAddr] where it names an IP and port.
//
// A failed dial is answered with its error for FailTimeout: the first one by
// every write, as the session is not yet decided, and after it the one of a
// destination by the writes to that destination, the datagrams held for it
// dropped. A conn that fails to read, or carries no datagram for IdleTimeout,
// is closed and forgotten, and its destination's next datagram dials again.
//
// The ctx of each dial is the one of ListenPacket until the socket is closed,
// which ends it, closes every conn and fails the reads and writes under way
// and after with [net.ErrClosed]. The deadlines of a socket are unsupported.
//
// Set as the ListenPacket of a [Handler], the sockets relay its sessions:
//
//	h := &udp.Handler{ListenPacket: udp.Proxied(dialer, udp.ProxiedOptions{})}
func Proxied(dialer netflow.Dialer, opts ProxiedOptions) netflow.ListenPacketFunc {
	return func(ctx context.Context, network, address string) (net.PacketConn, error) {
		ctx, cancel := context.WithCancel(ctx)
		conn := &proxiedConn{
			ctx:         ctx,
			cancel:      cancel,
			dialer:      dialer,
			retryAfter:  positive.Or(opts.FailTimeout, proxiedFailTimeout),
			idleTimeout: positive.Or(opts.IdleTimeout, 60*time.Second),
			queueLen:    positive.Or(opts.QueueSize, relayQueueLen),
			remotes:     make(map[string]*proxiedRemote),
			pending:     make(map[string]*[][]byte),
			failures:    make(map[string]proxiedFailure),
			decided:     make(chan struct{}),
			replies:     make(chan proxiedReply),
			done:        make(chan struct{}),
		}
		if opts.Symmetric {
			conn.started = true
			close(conn.decided)
		}
		return conn, nil
	}
}

// proxiedFailTimeout is the default of ProxiedOptions.FailTimeout.
const proxiedFailTimeout = time.Second

// proxiedConn is one UDP session's socket of Proxied, dialing on the first datagram to a destination.
type proxiedConn struct {
	ctx    context.Context
	cancel context.CancelFunc
	dialer netflow.Dialer
	// dialMu keeps the datagrams of a session not yet decided from dialing at once.
	dialMu      sync.Mutex
	retryAfter  time.Duration
	idleTimeout time.Duration
	queueLen    int

	mu      sync.Mutex
	cone    net.PacketConn
	remotes map[string]*proxiedRemote
	// pending are the datagrams kept for each destination whose conn is being dialed.
	pending map[string]*[][]byte
	// failure is the last failed dial until one succeeds, failures then that of each destination.
	failure  proxiedFailure
	failures map[string]proxiedFailure
	started  bool
	closed   bool

	// decided is closed once it is known whether the session is full cone: at the first dial, or at once when symmetric.
	decided chan struct{}
	replies chan proxiedReply
	done    chan struct{}
}

// proxiedRemote is the conn dialed for one destination.
type proxiedRemote struct {
	net.Conn
	source net.Addr
	// active is when it last carried a datagram, guarded by the session's mu.
	active time.Time
}

// proxiedReply is a datagram a destination's conn received, and the destination it is from.
type proxiedReply struct {
	payload []byte
	source  net.Addr
}

// proxiedFailure is a dial's error, answered instead of dialing until retry.
type proxiedFailure struct {
	err   error
	retry time.Time
}

func (c *proxiedConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	select {
	case <-c.decided:
	default:
		cone, remote, err := c.openFirst(addr)
		if err != nil {
			return 0, err
		}
		if cone != nil {
			return cone.WriteTo(p, addr)
		}
		if remote != nil {
			return remote.Write(p)
		}
	}
	if c.cone != nil {
		c.mu.Lock()
		closed := c.closed
		c.mu.Unlock()
		if closed {
			return 0, net.ErrClosed
		}
		return c.cone.WriteTo(p, addr)
	}
	return c.writeDestination(p, addr)
}

// openFirst dials the session's first conn, which decides whether it is full cone, unless another write already did.
func (c *proxiedConn) openFirst(addr net.Addr) (net.PacketConn, *proxiedRemote, error) {
	c.dialMu.Lock()
	defer c.dialMu.Unlock()
	destination := addr.String()
	now := time.Now()
	c.mu.Lock()
	started, closed, failed := c.started, c.closed, c.failure
	c.mu.Unlock()
	if closed {
		return nil, nil, net.ErrClosed
	}
	if started {
		return nil, nil, nil
	}
	if now.Before(failed.retry) {
		return nil, nil, failed.err
	}
	conn, err := c.dialer.DialContext(c.ctx, "udp", destination)
	c.mu.Lock()
	defer c.mu.Unlock()
	// Close ends the dial's ctx, so a dial failing then failed because of Close.
	if c.closed {
		if conn != nil {
			conn.Close()
		}
		return nil, nil, net.ErrClosed
	}
	if err != nil {
		c.failure = proxiedFailure{err: err, retry: time.Now().Add(c.retryAfter)}
		return nil, nil, err
	}
	c.started = true
	defer close(c.decided)
	// A dialed *net.UDPConn is connected, so it reaches its destination only.
	if packet, ok := conn.(net.PacketConn); ok {
		if _, connected := conn.(*net.UDPConn); !connected {
			c.cone = packet
			return packet, nil, nil
		}
	}
	found := &proxiedRemote{Conn: conn, source: addr, active: time.Now()}
	c.remotes[destination] = found
	go c.relay(destination, found)
	return nil, found, nil
}

// writeDestination sends p over addr's conn, or queues it while that conn is dialed without waiting for the dial.
func (c *proxiedConn) writeDestination(p []byte, addr net.Addr) (int, error) {
	destination := addr.String()
	now := time.Now()
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return 0, net.ErrClosed
	}
	c.expire(now)
	if queue, dialing := c.pending[destination]; dialing {
		if len(*queue) < c.queueLen {
			*queue = append(*queue, bytes.Clone(p))
		}
		c.mu.Unlock()
		return len(p), nil
	}
	if found := c.remotes[destination]; found != nil {
		found.active = now
		c.mu.Unlock()
		return found.Write(p)
	}
	if failed := c.failures[destination]; now.Before(failed.retry) {
		c.mu.Unlock()
		return 0, failed.err
	}
	c.pending[destination] = &[][]byte{bytes.Clone(p)}
	c.mu.Unlock()
	go c.dial(destination, addr)
	return len(p), nil
}

// dial opens destination's conn, then sends the datagrams queued for it in order before writes use it directly.
func (c *proxiedConn) dial(destination string, addr net.Addr) {
	conn, err := c.dialer.DialContext(c.ctx, "udp", destination)
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		if conn != nil {
			conn.Close()
		}
		return
	}
	if err != nil {
		delete(c.pending, destination)
		c.failures[destination] = proxiedFailure{err: err, retry: time.Now().Add(c.retryAfter)}
		c.mu.Unlock()
		return
	}
	delete(c.failures, destination)
	found := &proxiedRemote{Conn: conn, source: addr, active: time.Now()}
	c.remotes[destination] = found
	go c.relay(destination, found)
	for {
		queue := c.pending[destination]
		queued := *queue
		if len(queued) == 0 {
			delete(c.pending, destination)
			c.mu.Unlock()
			return
		}
		*queue = nil
		c.mu.Unlock()
		for _, payload := range queued {
			found.Write(payload)
		}
		c.mu.Lock()
		if c.closed {
			c.mu.Unlock()
			return
		}
	}
}

// expire closes and forgets the destinations' conns that carried no datagram for the idle timeout, and the dial failures past their retry.
func (c *proxiedConn) expire(now time.Time) {
	for destination, r := range c.remotes {
		if now.Sub(r.active) >= c.idleTimeout {
			delete(c.remotes, destination)
			r.Close()
		}
	}
	for destination, failed := range c.failures {
		if !now.Before(failed.retry) {
			delete(c.failures, destination)
		}
	}
}

// relay passes r's replies to ReadFrom until r fails, then forgets r.
func (c *proxiedConn) relay(destination string, r *proxiedRemote) {
	buf := make([]byte, 65535)
	for {
		n, err := r.Read(buf)
		if err != nil {
			c.mu.Lock()
			if c.remotes[destination] == r {
				delete(c.remotes, destination)
			}
			c.mu.Unlock()
			r.Close()
			return
		}
		c.mu.Lock()
		r.active = time.Now()
		c.mu.Unlock()
		select {
		case c.replies <- proxiedReply{payload: bytes.Clone(buf[:n]), source: r.source}:
		case <-c.done:
			return
		}
	}
}

func (c *proxiedConn) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case <-c.decided:
	case <-c.done:
		return 0, nil, net.ErrClosed
	}
	if c.cone != nil {
		n, source, err := c.cone.ReadFrom(p)
		return n, udpAddrOf(source), err
	}
	select {
	case reply := <-c.replies:
		return copy(p, reply.payload), udpAddrOf(reply.source), nil
	case <-c.done:
		return 0, nil, net.ErrClosed
	}
}

// udpAddrOf is addr as a *net.UDPAddr, which a session answers its client from, when it names an IP and port.
func udpAddrOf(addr net.Addr) net.Addr {
	if _, ok := addr.(*net.UDPAddr); ok || addr == nil {
		return addr
	}
	if addrPort, err := netip.ParseAddrPort(addr.String()); err == nil {
		return net.UDPAddrFromAddrPort(addrPort)
	}
	return addr
}

func (c *proxiedConn) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil
	}
	// The session is closed before the dials' ctx ends, so a dial that ends with it sees the session closed.
	c.closed = true
	c.cancel()
	close(c.done)
	var errs []error
	if c.cone != nil {
		errs = append(errs, c.cone.Close())
	}
	for _, r := range c.remotes {
		errs = append(errs, r.Close())
	}
	c.remotes = nil
	c.pending = nil
	return errors.Join(errs...)
}

func (c *proxiedConn) LocalAddr() net.Addr {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cone != nil {
		return c.cone.LocalAddr()
	}
	return &net.UDPAddr{}
}

func (c *proxiedConn) SetDeadline(t time.Time) error      { return errors.ErrUnsupported }
func (c *proxiedConn) SetReadDeadline(t time.Time) error  { return errors.ErrUnsupported }
func (c *proxiedConn) SetWriteDeadline(t time.Time) error { return errors.ErrUnsupported }
