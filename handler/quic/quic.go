// Package quic provides a [netflow.Handler] that serves UDP sessions as QUIC
// connections: it answers the handshakes of the clients, as the server, and
// calls a function for each connection.
//
// Register a [Handler] on a [netflow.ServeMux] for the "udp" network; the
// package registers nothing itself:
//
//	mux.Handle("udp", ":853", &quic.Handler{Config: config, ServeConn: serve})
//
// The connections are those of package [golang.org/x/net/quic], which is a
// work in progress, not ready for production, and may change without notice;
// so may this package with it. Neither serves HTTP/3: a
// [netflow.RejectHandler] for the UDP sessions has a client fall back from it
// to the HTTPS of package handler/https.
package quic

import (
	"cmp"
	"context"
	"net"
	"net/netip"
	"sync"
	"time"

	"golang.org/x/net/quic"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/internal/datagram"
	"github.com/wzshiming/netflow/internal/idle"
)

var _ netflow.Handler = (*Handler)(nil)

// A Handler serves a UDP session as the QUIC connections its client makes: it
// accepts the session, answers the handshake of each connection as a QUIC
// server configured by Config, and calls ServeConn for it. It rejects the flows
// of other networks, and every flow while Config, its TLSConfig or ServeConn is
// nil.
//
// A session carries the datagrams its client sends to any target, so the
// Handler serves each target of a session as an endpoint of its own, whatever
// the address and port: the RemoteAddr of a connection is the client of the
// flow, and its LocalAddr the target the client dialled.
type Handler struct {
	// Config configures the QUIC connections. Its TLSConfig must provide
	// the certificates, in Certificates, GetCertificate or
	// GetConfigForClient, and the protocols the clients may ask for, in
	// NextProtos.
	Config *quic.Config

	// ServeConn is called for each connection whose handshake is complete,
	// on its own goroutine. Its ctx ends once the connection is to be
	// served no more: as the target of the connection is dropped or the
	// session ends.
	//
	// The connection is closed once ServeConn returns, and what its
	// streams have not sent by then is lost: the Close of a stream waits
	// for the client to acknowledge what was written to it.
	ServeConn func(ctx context.Context, conn *quic.Conn)

	// IdleTimeout is how long a session may last without a datagram either
	// way to any target, and how long a target of it is served without a
	// datagram either way to it. If zero, it is 60 seconds.
	//
	// A connection ends before that if it idles for the MaxIdleTimeout of
	// Config, which is 30 seconds if zero.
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
	if f.Network() != "udp" || h.Config == nil || h.Config.TLSConfig == nil || h.ServeConn == nil {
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
		client:     net.UDPAddrFromAddrPort(unmap(f.Client())),
		config:     h.Config,
		serveConn:  h.ServeConn,
		idleFor:    cmp.Or(h.IdleTimeout, 60*time.Second),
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

// unmap returns addr with an IPv4-mapped IPv6 address as IPv4.
func unmap(addr netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port())
}

// session is a UDP session being served: its conn and the targets its client sent datagrams to.
type session struct {
	// ctx is the session's; each target's derives from it.
	ctx  context.Context
	conn net.PacketConn
	// client is what the endpoints are told their datagrams come from.
	client    *net.UDPAddr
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
		tg, ended := s.target(unmap(udpAddr.AddrPort()))
		if ended {
			return
		}
		if tg != nil {
			tg.deliver(buf[:n])
		}
	}
}

// target returns the session's target at addr, starting an endpoint for it if new; nil for one more target than maxTargets, or one whose endpoint cannot be started. ended tells that the session ended.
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
	}
	endpoint, err := quic.NewEndpoint(tg, s.config)
	if err != nil {
		cancel()
		return nil, false
	}
	tg.endpoint = endpoint
	tg.touchIdle, tg.stopIdle = idle.After(s.idleFor, func() { s.drop(tg) })
	s.targets[addr] = tg
	s.workers.Go(func() { s.accept(tg) })
	return tg, false
}

// accept calls serveConn for each connection of tg, on its own goroutine, and closes the connection once that returns, until tg is dropped.
func (s *session) accept(tg *target) {
	for {
		conn, err := tg.endpoint.Accept(tg.ctx)
		if err != nil {
			return
		}
		s.workers.Go(func() {
			defer conn.Abort(nil)
			s.serveConn(tg.ctx, conn)
		})
	}
}

// drop stops serving tg; the next datagram of its target starts an endpoint anew.
func (s *session) drop(tg *target) {
	s.mu.Lock()
	if s.targets[tg.addr] == tg {
		delete(s.targets, tg.addr)
	}
	s.mu.Unlock()
	tg.shutdown()
}

// end stops serving every target of the session and closes its conn, in that order: the endpoints tell the client that its connections are closed while the conn still carries it. Each call returns once that is done, whichever does it.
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

// queueLen is how many datagrams a target holds for its endpoint to read; more are dropped, as a network drops them, for QUIC to send again.
const queueLen = 128

// packetSize is the most bytes of a datagram that is queued: a datagram of an Ethernet MTU, as long as any that an endpoint of package quic reads whole.
const packetSize = 1472

var packetPool = sync.Pool{New: func() any { return new([packetSize]byte) }}

// packet is a datagram queued for an endpoint, in a pooled buffer.
type packet struct {
	buf *[packetSize]byte
	n   int
}

var _ net.PacketConn = (*target)(nil)

// target is one target of a session and the [net.PacketConn] of the endpoint that serves it: the socket a server would have bound to the target's address, with the client of the session as the peer of every datagram.
type target struct {
	session *session
	addr    netip.AddrPort
	// udpAddr is addr, as the source of the datagrams written to the session.
	udpAddr  *net.UDPAddr
	endpoint *quic.Endpoint
	// in holds the datagrams the client sent to addr.
	in chan packet
	// closed is closed by Close, which the endpoint calls once it is closed and its connections are over.
	closed    chan struct{}
	closeOnce sync.Once
	// ctx ends when the target is dropped.
	ctx    context.Context
	cancel context.CancelFunc
	// touchIdle restarts the time the target may idle, and stopIdle ends it.
	touchIdle func()
	stopIdle  func() bool
	shutOnce  sync.Once
}

// deliver queues a copy of the datagram b, which the client sent to the target, for the endpoint to read; one too long for an endpoint to read whole is dropped, as one more than the queue holds.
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

// shutdown ends the ctx of the target and closes its endpoint, and with it the connections, at once: the client is told that they are closed, and not waited for to acknowledge it.
func (t *target) shutdown() {
	t.shutOnce.Do(func() {
		t.cancel()
		// With a ctx that ended, Close waits for no client, only for the goroutines of the endpoint.
		t.endpoint.Close(t.ctx)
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

// Close ends the reads and writes of the endpoint; the session stays open, for its other targets.
func (t *target) Close() error {
	t.closeOnce.Do(func() { close(t.closed) })
	return nil
}

// LocalAddr returns the target, the address the endpoint serves.
func (t *target) LocalAddr() net.Addr { return t.udpAddr }

// SetDeadline does nothing: an endpoint sets no deadline on its conn.
func (t *target) SetDeadline(time.Time) error { return nil }

// SetReadDeadline does nothing, as SetDeadline.
func (t *target) SetReadDeadline(time.Time) error { return nil }

// SetWriteDeadline does nothing, as SetDeadline.
func (t *target) SetWriteDeadline(time.Time) error { return nil }
