// Package quic provides a [netflow.Handler] that serves UDP sessions as QUIC
// connections: it answers the handshakes of the clients, as the server, and
// calls a function for each connection.
//
// Register a [Handler] on a [netflow.ServeMux] for the "udp" network; the
// package registers nothing itself:
//
//	mux.Handle("udp", ":853", &quic.Handler{TLSConfig: config, ServeConn: serve})
//
// The connections are those of package [github.com/quic-go/quic-go], which
// follows a client that changes its address, as QUIC lets it: see [Handler].
// This package serves no HTTP/3 itself: a [netflow.RejectHandler] for the UDP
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
	"github.com/wzshiming/sni/quicsni"
	"github.com/wzshiming/sni/quicsni/quicgo"
	"github.com/wzshiming/sni/quicsni/quicid"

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
// Handler serves each target as a server of its own, whatever the address
// and port: the RemoteAddr of a connection is its client, and its LocalAddr
// the target the client dialled.
//
// # Migration
//
// A capture takes the datagrams of a client from another address or port as
// another session, as it does those of a client that changed networks or whose
// NAT bound it anew. The server of a target is so shared by every session that
// sends to the target, and finds the connections by their connection IDs, not
// by the address of their client: the datagrams of a connection that come in
// another session go on to it, and once the client validated its new path, the
// server answers it through that session. A connection so follows its client
// from session to session, for as long as one of them sends to its target.
//
// The server of a target runs behind a [quicsni.Mux], which hands the
// connections of each server name, as the ClientHello tells it, to a quic-go
// server of their own, with package [github.com/wzshiming/sni/quicsni/quicgo],
// and routes the datagrams to it by their connection IDs, which it makes. With
// IDs set, each ID is added to IDs with the server name of its connection, so
// that a handler of package sniff that shares the table finds the domain of a
// session that a client moving on purpose begins with an ID it never used
// before.
//
// A Handler must not be copied after first use, and its fields must not be
// changed once it serves a flow.
type Handler struct {
	// TLSConfig configures the handshakes. It must provide the
	// certificates, in Certificates, GetCertificate or GetConfigForClient,
	// and the protocols the clients may ask for, in NextProtos.
	TLSConfig *tls.Config

	// Config configures the QUIC connections; nil is the defaults of
	// package quic.
	Config *quic.Config

	// ServeConn is called for each connection whose handshake is complete,
	// on its own goroutine, with a ctx that carries the values of that of
	// the session the connection began in. Its ctx ends once the
	// connection is to be served no more: as no session sends to the
	// target of the connection any more, they all having ended or idled.
	//
	// The connection is closed once ServeConn returns, and what its
	// streams have not sent by then is lost: ServeConn should wait, for
	// instance on the Context of a stream it closed, for what it must
	// deliver.
	ServeConn func(ctx context.Context, conn *quic.Conn)

	// IdleTimeout is how long a session may last without a datagram either
	// way to any target, and how long it sends to a target, for the server
	// of the target, without a datagram either way to it. If zero or
	// negative, it is 60 seconds.
	//
	// A connection ends before that if it idles for the MaxIdleTimeout of
	// Config, which is 30 seconds if zero or Config is nil.
	IdleTimeout time.Duration

	// MaxTargets is how many targets a session may send to at once; the
	// datagrams to one more are dropped until a target idles. If zero, it
	// is 16; if negative, there is no limit.
	MaxTargets int

	// IDs, if not nil, keeps each connection ID the servers make, with the
	// server name of its connection: see Migration above.
	IDs *quicid.Table

	// mu guards targets, and the changes to the members of each: it is
	// taken before the membersMu of a target.
	mu      sync.Mutex
	targets map[netip.AddrPort]*target
}

// ServeFlow accepts the UDP session f and hands the datagrams its client
// sends to the server of each target, until the session idles, its conn fails
// or ctx ends. It then leaves the servers, closing those that no other session
// sends to, with every connection of theirs, telling the clients so, and
// returns once their calls of ServeConn returned, then closes the session.
func (h *Handler) ServeFlow(ctx context.Context, f netflow.Flow) {
	udp, ok := netflow.AsUDP(f)
	if !ok || h.TLSConfig == nil || h.ServeConn == nil {
		f.Reject()
		return
	}
	conn, err := udp.AcceptUDP()
	if err != nil {
		return
	}
	defer conn.Close()
	pc := net.PacketConn(conn)
	client := addrport.Unmap(f.Client())
	s := &session{
		h:          h,
		ctx:        ctx,
		conn:       pc,
		client:     client,
		clientAddr: net.UDPAddrFromAddrPort(client),
		idleFor:    positive.Or(h.IdleTimeout, 60*time.Second),
		maxTargets: cmp.Or(h.MaxTargets, 16),
		joined:     make(map[netip.AddrPort]*member),
	}
	touch, stop := idle.Bind(ctx, s.idleFor, s.end)
	defer stop()
	s.touch = touch
	s.read()
	s.end()
}

// session is a UDP session being served: its conn, and the servers of the targets its client sends to.
type session struct {
	h *Handler
	// ctx is the session's, whose values those of its connections carry.
	ctx  context.Context
	conn net.PacketConn
	// client is the client of the session, clientAddr it as what the servers are told their datagrams come from.
	client     netip.AddrPort
	clientAddr *net.UDPAddr
	// touch restarts the time the session may idle.
	touch func()
	// idleFor is how long the session sends to a target without a datagram either way.
	idleFor time.Duration
	// maxTargets is how many targets it may send to at once; negative means no limit.
	maxTargets int

	endOnce sync.Once
	mu      sync.Mutex
	ended   bool
	joined  map[netip.AddrPort]*member
	// leaving counts the calls of leave under way.
	leaving sync.WaitGroup
}

// member is a session sending to the server of a target.
type member struct {
	s  *session
	tg *target
	// touchIdle restarts the time the session may send to the target without a datagram, and stopIdle ends it.
	touchIdle func()
	stopIdle  func() bool
	// exiting tells that the member is leaving its server; the membersMu of its server guards it.
	exiting bool
}

// touched marks a datagram either way between the session and the target.
func (m *member) touched() {
	m.touchIdle()
	m.s.touch()
}

// read hands each datagram of the session to the server of the target it was sent to, until the conn of the session fails or the session ends.
func (s *session) read() {
	lender := datagram.LendFor(s.conn)
	defer lender.Close()
	for {
		buf := lender.Get()
		n, addr, err := s.conn.ReadFrom(buf[:])
		if err != nil {
			return
		}
		udpAddr, ok := addr.(*net.UDPAddr)
		if !ok {
			lender.Done()
			continue
		}
		m, ended := s.join(addrport.Unmap(udpAddr.AddrPort()))
		if ended {
			return
		}
		delivered := m != nil && m.tg.deliver(buf[:n], s.clientAddr)
		lender.Done()
		if delivered {
			m.touched()
		}
	}
}

// join returns the session as a member of the server of the target addr, joining it, and starting the server if none runs, if it sends to the target first; nil for one more target than maxTargets. ended tells that the session ended.
func (s *session) join(addr netip.AddrPort) (m *member, ended bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ended {
		return nil, true
	}
	if m, ok := s.joined[addr]; ok {
		return m, false
	}
	if s.maxTargets > 0 && len(s.joined) >= s.maxTargets {
		return nil, false
	}
	m = &member{s: s}
	m.tg = s.h.enter(addr, m)
	m.touchIdle, m.stopIdle = idle.After(s.idleFor, func() { s.leave(m) })
	s.joined[addr] = m
	return m, false
}

// leave has the session leave the server m is a member of; the next datagram to its target joins it anew. A member that end took already is left by end.
func (s *session) leave(m *member) {
	s.mu.Lock()
	if s.joined[m.tg.addr] != m {
		s.mu.Unlock()
		return
	}
	delete(s.joined, m.tg.addr)
	// end waits for it, so that the session ends once every server it leaves is shut down.
	s.leaving.Add(1)
	s.mu.Unlock()
	defer s.leaving.Done()
	m.stopIdle()
	s.h.exit(m)
}

// end has the session leave every server and closes its conn, in that order: a server no other session sends to tells its clients that their connections are closed while the conn still carries them. Each call returns once that is done, whichever does it.
func (s *session) end() {
	s.endOnce.Do(func() {
		s.mu.Lock()
		s.ended = true
		joined := s.joined
		s.joined = nil
		s.mu.Unlock()
		var wg sync.WaitGroup
		for _, m := range joined {
			wg.Go(func() {
				m.stopIdle()
				s.h.exit(m)
			})
		}
		wg.Wait()
		s.leaving.Wait()
		s.conn.Close()
	})
}

// enter adds m to the members of the server of the target addr, starting it if none runs, and returns the server.
func (h *Handler) enter(addr netip.AddrPort, m *member) *target {
	h.mu.Lock()
	defer h.mu.Unlock()
	tg := h.targets[addr]
	if tg == nil {
		tg = h.newTarget(addr)
		if h.targets == nil {
			h.targets = make(map[netip.AddrPort]*target)
		}
		h.targets[addr] = tg
	}
	// The latest session of a client is the one its connections are answered through.
	tg.membersMu.Lock()
	tg.members[m.s.client] = m
	tg.membersMu.Unlock()
	return tg
}

// exit removes m from the members of its server, and shuts the server down first if m is its last: the server tells the clients its connections are closed through the session of m.
func (h *Handler) exit(m *member) {
	tg := m.tg
	// h.mu is held until the server leaves targets, so that no session enters it once m is found its last.
	h.mu.Lock()
	tg.membersMu.Lock()
	// m is the last if every other member is leaving too: two that leave at once each see the other, and only the second to get here shuts the server down.
	last := false
	if tg.members[m.s.client] == m {
		m.exiting = true
		last = true
		for _, other := range tg.members {
			if !other.exiting {
				last = false
				break
			}
		}
	}
	tg.membersMu.Unlock()
	if last && h.targets[tg.addr] == tg {
		// A session that sends to the target from now on starts another server.
		delete(h.targets, tg.addr)
	}
	h.mu.Unlock()
	if last {
		tg.shutdown()
	}
	tg.membersMu.Lock()
	if tg.members[m.s.client] == m {
		delete(tg.members, m.s.client)
	}
	tg.membersMu.Unlock()
}

// member returns the member of tg whose session its client addr sends through, nil if none.
func (h *Handler) member(tg *target, addr net.Addr) *member {
	udpAddr, ok := addr.(*net.UDPAddr)
	if !ok {
		return nil
	}
	tg.membersMu.RLock()
	defer tg.membersMu.RUnlock()
	return tg.members[addrport.Unmap(udpAddr.AddrPort())]
}

// newTarget starts the server of the target addr, whose quic-go servers start as the first connection of their server name comes.
func (h *Handler) newTarget(addr netip.AddrPort) *target {
	ctx, cancel := context.WithCancel(context.Background())
	tg := &target{
		h:       h,
		addr:    addr,
		udpAddr: net.UDPAddrFromAddrPort(addr),
		in:      make(chan packet, queueLen),
		closed:  make(chan struct{}),
		ctx:     ctx,
		cancel:  cancel,
		members: make(map[netip.AddrPort]*member),
		hosts:   make(map[string]*host),
		conns:   make(map[*quic.Conn]struct{}),
	}
	tg.mux = quicsni.NewMux(tg)
	tg.workers.Go(func() { tg.mux.Serve(tg.route) })
	return tg
}

// host is the quic-go server of the connections of one server name to a target.
type host struct {
	route     *quicsni.Route
	transport *quic.Transport
	listener  *quic.Listener
}

// route returns the route of the connections of the server name name, starting its server if none runs; nil if the target is shut down, or the server cannot be started.
func (t *target) route(name string) *quicsni.Route {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.conns == nil {
		return nil
	}
	if hs, ok := t.hosts[name]; ok {
		return hs.route
	}
	route := t.mux.NewRoute()
	transport := &quic.Transport{
		Conn:                  quicgo.PacketConn(route),
		ConnectionIDGenerator: idGenerator{quicgo.ConnectionIDGenerator(route), t.h.IDs, t.addr, name},
	}
	listener, err := transport.Listen(t.h.TLSConfig, t.h.Config)
	if err != nil {
		route.Close()
		transport.Close()
		return nil
	}
	hs := &host{route: route, transport: transport, listener: listener}
	t.hosts[name] = hs
	t.workers.Go(func() { t.accept(hs) })
	return route
}

// idGenerator makes the connection IDs of the server of a server name with that of its route, and adds each to ids, unless nil.
type idGenerator struct {
	quic.ConnectionIDGenerator
	ids    *quicid.Table
	target netip.AddrPort
	name   string
}

func (g idGenerator) GenerateConnectionID() (quic.ConnectionID, error) {
	id, err := g.ConnectionIDGenerator.GenerateConnectionID()
	if err == nil && g.ids != nil {
		g.ids.Add(g.target, id.Bytes(), g.name)
	}
	return id, err
}

// queueLen is how many datagrams a target holds for its server to read; more are dropped, as a network drops them, for QUIC to send again.
const queueLen = 128

// packetSize is the most bytes of a datagram that is queued: a datagram of an Ethernet MTU, longer than any that a server of package quic reads whole.
const packetSize = 1472

var packetPool = sync.Pool{New: func() any { return new([packetSize]byte) }}

// packet is a datagram queued for a server, in a pooled buffer, and the client that sent it.
type packet struct {
	buf  *[packetSize]byte
	n    int
	from *net.UDPAddr
}

var _ net.PacketConn = (*target)(nil)

// target is the server of one target, and the [net.PacketConn] of its [quicsni.Mux]: the socket a server would have bound to the target's address, which reads the datagrams the sessions that send to it carry, and writes to each client through the latest of its sessions.
type target struct {
	h       *Handler
	addr    netip.AddrPort
	udpAddr *net.UDPAddr
	mux     *quicsni.Mux
	// in holds the datagrams the clients sent to addr.
	in chan packet
	// closed is closed by Close: it ends the reads and writes of mux.
	closed    chan struct{}
	closeOnce sync.Once
	// ctx ends when the server shuts down.
	ctx      context.Context
	cancel   context.CancelFunc
	shutOnce sync.Once
	// workers are the goroutines of mux, of the accepts, and the calls of ServeConn.
	workers sync.WaitGroup

	// members are the sessions that send to the target, by their client;
	// membersMu guards them, and the h.mu of the Handler their changes, so
	// that the write of each datagram takes a lock of the target alone.
	membersMu sync.RWMutex
	members   map[netip.AddrPort]*member

	mu sync.Mutex
	// hosts are the servers of each server name, behind the routes of mux.
	hosts map[string]*host
	// conns are the connections being served, nil once the server is shut down.
	conns map[*quic.Conn]struct{}
}

// accept calls ServeConn for each connection of hs, on its own goroutine, and closes the connection once that returns, until the server shuts down.
func (t *target) accept(hs *host) {
	for {
		conn, err := hs.listener.Accept(t.ctx)
		if err != nil {
			return
		}
		if !t.track(conn) {
			conn.CloseWithError(0, "")
			return
		}
		// The connection carries the values of the session it began in, and ends with the server.
		ctx := valuesContext{Context: t.ctx, values: context.Background()}
		if m := t.h.member(t, conn.RemoteAddr()); m != nil {
			ctx.values = m.s.ctx
		}
		t.workers.Go(func() {
			defer t.untrack(conn)
			t.h.ServeConn(ctx, conn)
		})
	}
}

// valuesContext is a ctx that ends as its Context does, and carries the values of values.
type valuesContext struct {
	context.Context
	values context.Context
}

func (c valuesContext) Value(key any) any { return c.values.Value(key) }

// track adds conn to those that shutdown closes; false if the server is shut down already.
func (t *target) track(conn *quic.Conn) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.conns == nil {
		return false
	}
	t.conns[conn] = struct{}{}
	return true
}

// untrack closes conn, as ServeConn returned, telling the client so; it stays among those of the server until then, for shutdown to wait for its close before that of the transport.
func (t *target) untrack(conn *quic.Conn) {
	conn.CloseWithError(0, "")
	t.mu.Lock()
	delete(t.conns, conn)
	t.mu.Unlock()
}

// deliver queues a copy of the datagram b, which the client from sent to the target, for the server to read; one too long to queue is dropped, as one more than the queue holds. It reports whether b was queued.
func (t *target) deliver(b []byte, from *net.UDPAddr) bool {
	if len(b) > packetSize {
		return false
	}
	buf := packetPool.Get().(*[packetSize]byte)
	select {
	case t.in <- packet{buf, copy(buf[:], b), from}:
		return true
	default:
		packetPool.Put(buf)
		return false
	}
}

// shutdown ends the ctx of the server, closes its connections, telling the clients so without waiting for them to acknowledge it, then its listeners, mux and transports, and returns once its calls of ServeConn returned.
func (t *target) shutdown() {
	t.shutOnce.Do(func() {
		t.cancel()
		t.mu.Lock()
		conns, hosts := t.conns, t.hosts
		t.conns, t.hosts = nil, nil
		t.mu.Unlock()
		var wg sync.WaitGroup
		for conn := range conns {
			// CloseWithError returns once the connection sent its CONNECTION_CLOSE.
			wg.Go(func() { conn.CloseWithError(0, "") })
		}
		wg.Wait()
		for _, hs := range hosts {
			hs.listener.Close()
		}
		// The transports close the connections still in their handshake, and return once they stop reading, which closing the mux ends.
		t.mux.Close()
		for _, hs := range hosts {
			hs.transport.Close()
		}
		t.workers.Wait()
	})
}

// ReadFrom returns the next datagram a client sent to the target, and the client.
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
		return n, p.from, nil
	case <-t.closed:
		return 0, nil, net.ErrClosed
	}
}

// WriteTo sends b from the target to the client addr, through the latest session of the client that sends to the target; with none it is dropped, as a network would drop it.
func (t *target) WriteTo(b []byte, addr net.Addr) (int, error) {
	select {
	case <-t.closed:
		return 0, net.ErrClosed
	default:
	}
	m := t.h.member(t, addr)
	if m == nil {
		return len(b), nil
	}
	n, err := m.s.conn.WriteTo(b, t.udpAddr)
	if err == nil {
		m.touched()
	}
	return n, err
}

// Close ends the reads and writes of the mux; the sessions stay open, for their other targets.
func (t *target) Close() error {
	t.closeOnce.Do(func() { close(t.closed) })
	return nil
}

// LocalAddr returns the target, the address the server serves.
func (t *target) LocalAddr() net.Addr { return t.udpAddr }

// SetReadBuffer does nothing: the queue of a target is queueLen datagrams.
func (t *target) SetReadBuffer(int) error { return nil }

// SetWriteBuffer does nothing: the target writes to the conns of its sessions.
func (t *target) SetWriteBuffer(int) error { return nil }

// SetDeadline does nothing: the mux reads until Close.
func (t *target) SetDeadline(time.Time) error { return nil }

// SetReadDeadline does nothing, as SetDeadline.
func (t *target) SetReadDeadline(time.Time) error { return nil }

// SetWriteDeadline does nothing, as SetDeadline.
func (t *target) SetWriteDeadline(time.Time) error { return nil }
