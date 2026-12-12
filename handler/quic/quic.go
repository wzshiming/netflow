// Package quic provides a [netflow.Handler] that serves UDP sessions as QUIC
// connections: it answers the handshakes of the clients, as the server, and
// calls a function for each connection.
//
// Register a [Handler] on a [netflow.ServeMux] for the "udp" network; the
// package registers nothing itself:
//
//	mux.Handle("udp", ":853", &quic.Handler{TLSConfig: config, ServeConn: serve})
//
// The connections are those of package [github.com/quic-go/quic-go]. This
// package serves no HTTP/3 itself: a [netflow.RejectHandler] for the UDP
// sessions has a client fall back from it to the HTTPS of package
// handler/https.
package quic

import (
	"cmp"
	"context"
	"crypto/tls"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/internal/addrport"
	"github.com/wzshiming/netflow/internal/datagram"
	"github.com/wzshiming/netflow/internal/idle"
	"github.com/wzshiming/netflow/internal/positive"
)

var _ netflow.Handler = (*Handler)(nil)

// A Handler serves a UDP session as the QUIC connections its client makes: it
// accepts the session, answers the handshake of each connection as a QUIC
// server configured by TLSConfig and Config, and calls ServeConn for it. It
// rejects the flows of other networks, and every flow while TLSConfig or
// ServeConn is nil.
//
// A session carries the datagrams its client sends to any target, so the
// Handler serves each target of a session as a server of its own, whatever
// the address and port: the RemoteAddr of a connection is the client of the
// flow, and its LocalAddr the target the client dialled.
type Handler struct {
	// TLSConfig configures the handshakes. It must provide the
	// certificates, in Certificates, GetCertificate or GetConfigForClient,
	// and the protocols the clients may ask for, in NextProtos.
	TLSConfig *tls.Config

	// Config configures the QUIC connections; nil is the defaults of
	// package quic.
	Config *quic.Config

	// ServeConn is called for each connection whose handshake is complete,
	// on its own goroutine. Its ctx ends once the connection is to be
	// served no more: as the target of the connection is dropped or the
	// session ends.
	//
	// The connection is closed once ServeConn returns, and what its
	// streams have not sent by then is lost: ServeConn should wait, for
	// instance on the Context of a stream it closed, for what it must
	// deliver.
	ServeConn func(ctx context.Context, conn *quic.Conn)

	// IdleTimeout is how long a session may last without a datagram either
	// way to any target, and how long a target of it is served without a
	// datagram either way to it. If zero or negative, it is 60 seconds.
	//
	// A connection ends before that if it idles for the MaxIdleTimeout of
	// Config, which is 30 seconds if zero or Config is nil.
	IdleTimeout time.Duration

	// MaxTargets is how many targets a session may be served at once; the
	// datagrams to one more are dropped until a target idles. If zero, it
	// is 16; if negative, there is no limit.
	MaxTargets int
}

// ServeFlow accepts the UDP session f and serves the QUIC connections of its
// client, to each target the client sends datagrams to, until the session
// idles, its conn fails or ctx ends. It then closes every connection of the
// session, telling the client so, closes the session, and returns once the
// calls of ServeConn returned.
func (h *Handler) ServeFlow(ctx context.Context, f netflow.Flow) {
	if f.Network() != "udp" || h.TLSConfig == nil || h.ServeConn == nil {
		f.Reject()
		return
	}
	conn, err := f.Accept()
	if err != nil {
		return
	}
	defer conn.Close()
	pc, ok := conn.(net.PacketConn)
	if !ok {
		return
	}
	s := &session{
		ctx:        ctx,
		conn:       pc,
		client:     net.UDPAddrFromAddrPort(addrport.Unmap(f.Client())),
		tlsConfig:  h.TLSConfig,
		config:     h.Config,
		serveConn:  h.ServeConn,
		idleFor:    positive.Or(h.IdleTimeout, 60*time.Second),
		maxTargets: cmp.Or(h.MaxTargets, 16),
		targets:    make(map[netip.AddrPort]*target),
	}
	stop := context.AfterFunc(ctx, s.end)
	defer stop()
	touch, stopIdle := idle.After(s.idleFor, s.end)
	defer stopIdle()
	s.touch = touch
	s.read()
	s.end()
	s.workers.Wait()
}

// session is a UDP session being served: its conn and the targets its client sent datagrams to.
type session struct {
	// ctx is the session's; each target's derives from it.
	ctx  context.Context
	conn net.PacketConn
	// client is what the servers are told their datagrams come from.
	client    *net.UDPAddr
	tlsConfig *tls.Config
	config    *quic.Config
	serveConn func(ctx context.Context, conn *quic.Conn)
	// touch restarts the time the session may idle.
	touch func()
	// idleFor is how long a target may go without a datagram either way.
	idleFor time.Duration
	// maxTargets is how many targets may be served at once; negative means no limit.
	maxTargets int

	endOnce sync.Once
	mu      sync.Mutex
	ended   bool
	targets map[netip.AddrPort]*target
	// workers are the goroutines that accept and serve the connections.
	workers sync.WaitGroup
}

// read hands each datagram of the session to the target it was sent to, until the conn of the session fails or the session ends.
func (s *session) read() {
	buf := datagram.Get()
	defer datagram.Put(buf)
	for {
		n, addr, err := s.conn.ReadFrom(buf[:])
		if err != nil {
			return
		}
		udpAddr, ok := addr.(*net.UDPAddr)
		if !ok {
			continue
		}
		tg, ended := s.target(addrport.Unmap(udpAddr.AddrPort()))
		if ended {
			return
		}
		if tg != nil {
			tg.deliver(buf[:n])
		}
	}
}

// target returns the session's target at addr, starting a server for it if new; nil for one more target than maxTargets, or one whose server cannot be started. ended tells that the session ended.
func (s *session) target(addr netip.AddrPort) (tg *target, ended bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ended {
		return nil, true
	}
	if tg, ok := s.targets[addr]; ok {
		return tg, false
	}
	if s.maxTargets > 0 && len(s.targets) >= s.maxTargets {
		return nil, false
	}
	ctx, cancel := context.WithCancel(s.ctx)
	tg = &target{
		session: s,
		addr:    addr,
		udpAddr: net.UDPAddrFromAddrPort(addr),
		in:      make(chan packet, queueLen),
		closed:  make(chan struct{}),
		ctx:     ctx,
		cancel:  cancel,
		conns:   make(map[*quic.Conn]struct{}),
	}
	tg.transport = &quic.Transport{Conn: tg}
	listener, err := tg.transport.Listen(s.tlsConfig, s.config)
	if err != nil {
		tg.Close()
		tg.transport.Close()
		cancel()
		return nil, false
	}
	tg.listener = listener
	tg.touchIdle, tg.stopIdle = idle.After(s.idleFor, func() { s.drop(tg) })
	s.targets[addr] = tg
	s.workers.Go(func() { s.accept(tg) })
	return tg, false
}

// accept calls serveConn for each connection of tg, on its own goroutine, and closes the connection once that returns, until tg is dropped.
func (s *session) accept(tg *target) {
	for {
		conn, err := tg.listener.Accept(tg.ctx)
		if err != nil {
			return
		}
		if !tg.track(conn) {
			conn.CloseWithError(0, "")
			return
		}
		s.workers.Go(func() {
			defer tg.untrack(conn)
			s.serveConn(tg.ctx, conn)
		})
	}
}

// drop stops serving tg; the next datagram of its target starts a server anew.
func (s *session) drop(tg *target) {
	s.mu.Lock()
	if s.targets[tg.addr] == tg {
		delete(s.targets, tg.addr)
	}
	s.mu.Unlock()
	tg.shutdown()
}

// end stops serving every target of the session and closes its conn, in that order: the servers tell the client that its connections are closed while the conn still carries it. Each call returns once that is done, whichever does it.
func (s *session) end() {
	s.endOnce.Do(func() {
		s.mu.Lock()
		s.ended = true
		targets := s.targets
		s.targets = nil
		s.mu.Unlock()
		for _, tg := range targets {
			tg.shutdown()
		}
		s.conn.Close()
	})
}

// queueLen is how many datagrams a target holds for its server to read; more are dropped, as a network drops them, for QUIC to send again.
const queueLen = 128

// packetSize is the most bytes of a datagram that is queued: a datagram of an Ethernet MTU, longer than any that a server of package quic reads whole.
const packetSize = 1472

var packetPool = sync.Pool{New: func() any { return new([packetSize]byte) }}

// packet is a datagram queued for a server, in a pooled buffer.
type packet struct {
	buf *[packetSize]byte
	n   int
}

var _ net.PacketConn = (*target)(nil)

// target is one target of a session and the [net.PacketConn] of the server that serves it: the socket a server would have bound to the target's address, with the client of the session as the peer of every datagram.
type target struct {
	session *session
	addr    netip.AddrPort
	// udpAddr is addr, as the source of the datagrams written to the session.
	udpAddr   *net.UDPAddr
	transport *quic.Transport
	listener  *quic.Listener
	// in holds the datagrams the client sent to addr.
	in chan packet
	// closed is closed by Close, once the connections of the target are closed: it ends the reads and writes of its transport.
	closed    chan struct{}
	closeOnce sync.Once
	// ctx ends when the target is dropped.
	ctx    context.Context
	cancel context.CancelFunc
	// touchIdle restarts the time the target may idle, and stopIdle ends it.
	touchIdle func()
	stopIdle  func() bool
	shutOnce  sync.Once

	mu sync.Mutex
	// conns are the connections being served, nil once the target is shut down.
	conns map[*quic.Conn]struct{}
}

// track adds conn to those that shutdown closes; false if the target is shut down already.
func (t *target) track(conn *quic.Conn) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.conns == nil {
		return false
	}
	t.conns[conn] = struct{}{}
	return true
}

// untrack closes conn, as ServeConn returned, telling the client so; it stays among those of the target until then, for shutdown to wait for its close before that of the transport.
func (t *target) untrack(conn *quic.Conn) {
	conn.CloseWithError(0, "")
	t.mu.Lock()
	delete(t.conns, conn)
	t.mu.Unlock()
}

// deliver queues a copy of the datagram b, which the client sent to the target, for the server to read; one too long to queue is dropped, as one more than the queue holds.
func (t *target) deliver(b []byte) {
	if len(b) > packetSize {
		return
	}
	buf := packetPool.Get().(*[packetSize]byte)
	select {
	case t.in <- packet{buf, copy(buf[:], b)}:
		t.touchIdle()
		t.session.touch()
	default:
		packetPool.Put(buf)
	}
}

// shutdown ends the ctx of the target, closes its connections, telling the client so without waiting for it to acknowledge it, and then its server and transport.
func (t *target) shutdown() {
	t.shutOnce.Do(func() {
		t.cancel()
		t.mu.Lock()
		conns := t.conns
		t.conns = nil
		t.mu.Unlock()
		var wg sync.WaitGroup
		for conn := range conns {
			// CloseWithError returns once the connection sent its CONNECTION_CLOSE.
			wg.Go(func() { conn.CloseWithError(0, "") })
		}
		wg.Wait()
		t.listener.Close()
		// The transport closes the connections still in their handshake, and returns once it stops reading, which Close ends.
		t.Close()
		t.transport.Close()
		t.stopIdle()
	})
}

// ReadFrom returns the next datagram the client sent to the target, as one from the client.
func (t *target) ReadFrom(b []byte) (int, net.Addr, error) {
	select {
	case <-t.closed:
		return 0, nil, net.ErrClosed
	default:
	}
	select {
	case p := <-t.in:
		n := copy(b, p.buf[:p.n])
		packetPool.Put(p.buf)
		return n, t.session.client, nil
	case <-t.closed:
		return 0, nil, net.ErrClosed
	}
}

// WriteTo sends b to the client of the session, the peer of every datagram whatever addr is, from the target.
func (t *target) WriteTo(b []byte, _ net.Addr) (int, error) {
	select {
	case <-t.closed:
		return 0, net.ErrClosed
	default:
	}
	n, err := t.session.conn.WriteTo(b, t.udpAddr)
	if err == nil {
		t.touchIdle()
		t.session.touch()
	}
	return n, err
}

// Close ends the reads and writes of the transport; the session stays open, for its other targets.
func (t *target) Close() error {
	t.closeOnce.Do(func() { close(t.closed) })
	return nil
}

// LocalAddr returns the target, the address the server serves.
func (t *target) LocalAddr() net.Addr { return t.udpAddr }

// SetReadBuffer does nothing: the queue of a target is queueLen datagrams.
func (t *target) SetReadBuffer(int) error { return nil }

// SetWriteBuffer does nothing: the target writes to the conn of its session.
func (t *target) SetWriteBuffer(int) error { return nil }

// SetDeadline does nothing: a transport sets a deadline on its conn only as it closes, and shutdown ends its reads with Close before.
func (t *target) SetDeadline(time.Time) error { return nil }

// SetReadDeadline does nothing, as SetDeadline.
func (t *target) SetReadDeadline(time.Time) error { return nil }

// SetWriteDeadline does nothing, as SetDeadline.
func (t *target) SetWriteDeadline(time.Time) error { return nil }
