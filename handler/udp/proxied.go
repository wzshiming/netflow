package udp

import (
	"cmp"
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/addrport"
	"github.com/wzshiming/netflow/datagram"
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

	// MaxTargets is how many destinations a socket that dials one conn per
	// destination holds at once; a datagram to one more closes the conn of a
	// destination whose last datagram, either way, is among the oldest, as
	// that of [Handler] does. If zero, it is 256; if negative, there is no
	// limit.
	MaxTargets int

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
// datagrams sent to it while it dials or sends, QueueSize at most, to send
// them in order; more are dropped. A reply comes from the destination of its
// conn, a [*net.UDPAddr] where it names an IP and port. It holds MaxTargets
// destinations at most, closing the conn of one of the idlest for one more.
//
// A failed dial is answered with its error for FailTimeout: the first one by
// every write, as the session is not yet decided, and after it the one of a
// destination by the writes to that destination, the datagrams held for it
// dropped. A conn that fails to read or write, or carries no datagram for
// IdleTimeout, is closed and forgotten, and its destination's next datagram
// dials again.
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
			ctx:        ctx,
			cancel:     cancel,
			dialer:     dialer,
			retryAfter: positive.Or(opts.FailTimeout, proxiedFailTimeout),
			decided:    make(chan struct{}),
			replies:    make(chan proxiedReply),
			waited:     make(chan proxiedReply, 1),
			done:       make(chan struct{}),
		}
		conn.targets = &targetSet[string]{
			ctx: ctx,
			dial: func(ctx context.Context, destination string) (net.Conn, error) {
				return dialer.DialContext(ctx, "udp", destination)
			},
			sourceOf:   proxiedSource,
			reply:      conn.deliver,
			idleFor:    positive.Or(opts.IdleTimeout, 60*time.Second),
			queueLen:   positive.Or(opts.QueueSize, relayQueueLen),
			maxTargets: cmp.Or(opts.MaxTargets, relayMaxTargets),
			failFor:    conn.retryAfter,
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

// proxiedConn is one UDP session's socket of Proxied: full cone through its first conn, or else dialing a conn per destination, the targets of a targetSet keyed by the destination's String.
type proxiedConn struct {
	ctx    context.Context
	cancel context.CancelFunc
	dialer netflow.Dialer
	// dialMu keeps the datagrams of a session not yet decided from dialing at once.
	dialMu     sync.Mutex
	retryAfter time.Duration
	targets    *targetSet[string]

	mu   sync.Mutex
	cone net.PacketConn
	// failure is the failed first dial, answered until its retry; those of each destination after are in targets.
	failure dialFailure
	started bool
	closed  bool

	// wait waits for a datagram of cone, nil where it cannot tell; set by waitOnce.
	waitOnce sync.Once
	wait     func() error

	// decided is closed once it is known whether the session is full cone: at the first dial, or at once when symmetric.
	decided chan struct{}
	replies chan proxiedReply
	// waited holds the reply a WaitRead found, for the next read.
	waited chan proxiedReply
	done   chan struct{}
}

// proxiedReply is a datagram a destination's conn received, and the destination it is from.
type proxiedReply struct {
	datagram.Queued
	source net.Addr
}

func (c *proxiedConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	cone, err := c.coneTo(addr)
	if err != nil {
		return 0, err
	}
	if cone != nil {
		return cone.WriteTo(p, addr)
	}
	return c.sendTo(p, addr.String())
}

// WriteToAddrPort writes as WriteTo does, without a *net.UDPAddr for addr where the conn it goes to takes none, see [addrport.WriteTo].
func (c *proxiedConn) WriteToAddrPort(p []byte, addr netip.AddrPort) (int, error) {
	var first net.Addr
	select {
	case <-c.decided:
	default:
		first = net.UDPAddrFromAddrPort(addr)
	}
	cone, err := c.coneTo(first)
	if err != nil {
		return 0, err
	}
	if cone != nil {
		return addrport.WriteTo(cone, p, addr)
	}
	// The address as a *net.UDPAddr has it, so that both name one destination.
	return c.sendTo(p, addrport.Unmap(addr).String())
}

// TryWriteToAddrPort writes as WriteToAddrPort does, unless that would wait, as for the first dial, see [addrport.TryWriteTo]. A session of a conn per destination takes none so.
func (c *proxiedConn) TryWriteToAddrPort(p []byte, addr netip.AddrPort) (int, error) {
	select {
	case <-c.decided:
	default:
		return 0, addrport.ErrWouldBlock
	}
	if c.cone == nil {
		return 0, errors.ErrUnsupported
	}
	return addrport.TryWriteTo(c.cone, p, addr)
}

// sendTo sends p to destination through the conn it has of its own.
func (c *proxiedConn) sendTo(p []byte, destination string) (int, error) {
	if err := c.targets.send(destination, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

// coneTo returns the conn of a full cone session, and nil for one of a conn per destination; a session not yet decided dials addr first.
func (c *proxiedConn) coneTo(addr net.Addr) (net.PacketConn, error) {
	select {
	case <-c.decided:
	default:
		cone, err := c.openFirst(addr)
		if cone != nil || err != nil {
			return cone, err
		}
	}
	if c.cone == nil {
		return nil, nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil, net.ErrClosed
	}
	return c.cone, nil
}

// openFirst dials the session's first conn, which decides whether it is full cone, unless another write already did. It returns the conn of a full cone session; that of a destination it hands to targets.
func (c *proxiedConn) openFirst(addr net.Addr) (net.PacketConn, error) {
	c.dialMu.Lock()
	defer c.dialMu.Unlock()
	destination := addr.String()
	now := time.Now()
	c.mu.Lock()
	started, closed, failed := c.started, c.closed, c.failure
	c.mu.Unlock()
	if closed {
		return nil, net.ErrClosed
	}
	if started {
		return nil, nil
	}
	if now.Before(failed.retry) {
		return nil, failed.err
	}
	conn, err := c.dialer.DialContext(c.ctx, "udp", destination)
	c.mu.Lock()
	defer c.mu.Unlock()
	// Close ends the dial's ctx, so a dial failing then failed because of Close.
	if c.closed {
		if conn != nil {
			conn.Close()
		}
		return nil, net.ErrClosed
	}
	if err != nil {
		c.failure = dialFailure{err: err, retry: time.Now().Add(c.retryAfter)}
		return nil, err
	}
	c.started = true
	defer close(c.decided)
	// A dialed *net.UDPConn is connected, so it reaches its destination only.
	if packet, ok := conn.(net.PacketConn); ok {
		if _, connected := conn.(*net.UDPConn); !connected {
			c.cone = packet
			return packet, nil
		}
	}
	// Close, which closes targets, waits for c.mu, so targets is open.
	c.targets.adopt(destination, conn)
	return nil, nil
}

// deliver hands b, a datagram from source, to a ReadFrom, waiting for one until the socket is closed.
func (c *proxiedConn) deliver(source net.Addr, b []byte) error {
	reply := proxiedReply{Queued: datagram.Queue(b), source: source}
	select {
	case c.replies <- reply:
		return nil
	case <-c.done:
		reply.Release()
		return net.ErrClosed
	}
}

// proxiedSource is the address the replies of destination come from: a *net.UDPAddr where it names an IP and port, else destination as it is.
func proxiedSource(destination string) net.Addr {
	if addrPort, err := netip.ParseAddrPort(destination); err == nil {
		return net.UDPAddrFromAddrPort(addrPort)
	}
	return proxiedDestination(destination)
}

// proxiedDestination is a destination that names no IP and port.
type proxiedDestination string

func (d proxiedDestination) Network() string { return "udp" }
func (d proxiedDestination) String() string  { return string(d) }

func (c *proxiedConn) ReadFrom(p []byte) (int, net.Addr, error) {
	cone, err := c.readCone()
	if err != nil {
		return 0, nil, err
	}
	if cone != nil {
		n, source, err := cone.ReadFrom(p)
		return n, udpAddrOf(source), err
	}
	return c.readReply(p)
}

// ReadFromAddrPort reads as ReadFrom does, without a *net.UDPAddr for the source where the conn it comes from gives none, see [addrport.ReadFrom].
func (c *proxiedConn) ReadFromAddrPort(p []byte) (int, netip.AddrPort, error) {
	cone, err := c.readCone()
	if err != nil {
		return 0, netip.AddrPort{}, err
	}
	if cone != nil {
		return addrport.ReadFrom(cone, p)
	}
	n, source, err := c.readReply(p)
	return n, addrport.Of(source), err
}

// readCone waits until the session is decided, and returns the conn of a full cone one, nil for one of a conn per destination.
func (c *proxiedConn) readCone() (net.PacketConn, error) {
	// Checked first: a reply that WaitRead found is not read once the session is closed.
	select {
	case <-c.done:
		return nil, net.ErrClosed
	default:
	}
	select {
	case <-c.decided:
		return c.cone, nil
	case <-c.done:
		return nil, net.ErrClosed
	}
}

// readReply reads the next reply to a session of a conn per destination: the one WaitRead found, if it did, first.
func (c *proxiedConn) readReply(p []byte) (int, net.Addr, error) {
	var reply proxiedReply
	select {
	case reply = <-c.waited:
	default:
		select {
		case reply = <-c.waited:
		case reply = <-c.replies:
		case <-c.done:
			return 0, nil, net.ErrClosed
		}
	}
	n := copy(p, reply.Data)
	reply.Release()
	return n, reply.source, nil
}

// WaitRead waits until a read would not block, as [datagram.Waiter] looks for, so that a relay that waits for the replies of a session holds no buffer. It is for one reader at a time. It returns [errors.ErrUnsupported] for a full cone session whose conn cannot tell.
func (c *proxiedConn) WaitRead() error {
	cone, err := c.readCone()
	if err != nil {
		return err
	}
	if cone != nil {
		c.waitOnce.Do(func() { c.wait = datagram.Waiter(cone) })
		if c.wait == nil {
			return errors.ErrUnsupported
		}
		return c.wait()
	}
	if len(c.waited) > 0 {
		return nil
	}
	select {
	case reply := <-c.replies:
		select {
		case c.waited <- reply:
			return nil
		case <-c.done:
			reply.Release()
		}
	case <-c.done:
	}
	return net.ErrClosed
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
	// The session and its targets are closed before the dials' ctx ends, so a dial that ends with it sees them closed.
	c.closed = true
	c.targets.close()
	c.cancel()
	close(c.done)
	if c.cone != nil {
		return c.cone.Close()
	}
	return nil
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
