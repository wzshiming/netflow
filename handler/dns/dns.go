// Package dns provides a [netflow.Handler] that is a mirror DNS server: it
// answers the DNS queries of the flows it serves, over UDP and over TCP, with
// what the upstream DNS server answers. It asks the upstream over TCP, so that
// DNS keeps working through a proxy that only carries TCP, and keeps the
// replies to answer later queries itself, also while the upstream is down.
//
// Register a [Handler] on a [netflow.ServeMux] for both networks at the DNS
// port; the package registers nothing itself:
//
//	h := &dns.Handler{}
//	mux.Handle("udp", ":53", h)
//	mux.Handle("tcp", ":53", h)
package dns

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/internal/idle"
	"github.com/wzshiming/netflow/internal/positive"
)

var _ netflow.Handler = (*Handler)(nil)

// A Handler serves a UDP session or a TCP connection as a DNS server that
// mirrors its upstream: every DNS query a client sends gets the answer of the
// upstream, which is the servers of Upstreams or else the server the client
// addressed, asked over TCP conns, dialled through DialContext, that all the
// flows served share. It rejects the flows of other networks.
//
// The replies are kept in a cache all the flows served share, and a query a
// kept reply answers is answered from it at once: within the lifetime the TTLs
// of the reply give it without asking upstream, and for MaxStale after with
// TTLs of 0, the upstream then being asked for a new reply once the client has
// its answer, so that a mirror whose upstream is down goes on answering what it
// has.
//
// A query no kept reply answers goes upstream, once for the clients asking the
// same at once, is sent once more on a new conn if a failed one left it
// unanswered, and is answered with SERVFAIL if the upstream does not answer.
//
// A reply too long for the UDP payload size of the client, 512 bytes unless its
// OPT record tells more, is sent truncated, for the client to ask again over
// TCP. Over UDP a query is read up to 4096 bytes, far more than one question
// and its OPT record take: a longer one is cut there and so, not parsing,
// refused; over TCP it is read whole.
//
// Any other request is refused without asking upstream: a zone transfer, which
// takes more than one reply, with REFUSED, another opcode with NOTIMP, and a
// query of not exactly one question, or that does not parse, with FORMERR.
//
// The zero value is a Handler that mirrors each server its clients address,
// dialled with the zero [net.Dialer]. A Handler must not be copied after first
// use.
type Handler struct {
	// DialContext dials the upstream servers, with network "tcp". Its ctx
	// carries the client of the flow the dial is for, as
	// [netflow.ClientAddr] returns it. If nil, they are dialled with the
	// zero [net.Dialer].
	DialContext netflow.DialFunc

	// Upstreams, if not empty, are the host:port addresses of the DNS
	// servers mirrored, as one, for every query, whichever server the
	// client addressed; replies still come back from that server. If empty,
	// each addressed server is mirrored.
	//
	// A query goes to the first of them, and on to the next when one fails:
	// when it cannot be dialled, does not answer within its share of
	// IdleTimeout, which the servers not yet asked split evenly, or answers
	// SERVFAIL. The reply of the last one asked stands. A server that
	// failed to answer is asked after the others for the FailTimeout that
	// follows.
	//
	// Upstreams must be set before the Handler serves a flow.
	Upstreams []string

	// FailTimeout is how long a server of Upstreams that failed to answer
	// is asked after the others. If zero, it is 30 seconds; if negative, a
	// server that failed keeps its place.
	FailTimeout time.Duration

	// MaxInFlight is how many queries of one flow may wait for their
	// answers at once: a UDP session drops the queries beyond it, a TCP
	// connection reads no more until one is answered. If zero or negative,
	// it is 64.
	MaxInFlight int

	// IdleTimeout is how long a flow is served without a message either way
	// and none awaiting its answer; a query the upstream leaves unanswered,
	// or a TCP dial not back, for this long is given up. If zero or
	// negative, it is 10 seconds.
	IdleTimeout time.Duration

	// CacheSize is the most replies the cache keeps to answer later DNS
	// queries with. If zero, it is 4096; if negative, the cache is
	// disabled.
	CacheSize int

	// MaxStale is how long past its lifetime a kept reply still answers,
	// while the upstream is asked for a new one or does not give one. If
	// zero, it is 24 hours; if negative, no reply answers past its
	// lifetime.
	MaxStale time.Duration

	// FilterAAAA, if not nil, tells, given the ctx of a query, which carries
	// the client of its flow as [netflow.ClientAddr] returns it, whether the
	// answer is to keep IPv6 addresses back from that client, for a path
	// that cannot reach them, such as through a proxy without IPv6: the
	// client then connects over IPv4 alone.
	//
	// When it does, an AAAA query is answered at once with NOERROR and no
	// records, without asking upstream; and the AAAA records, with the RRSIG
	// records covering them, are taken out of any other reply, as of an ANY
	// query, along with the ipv6hint parameter of its SVCB and HTTPS records.
	// A DNSSEC-validating client finds such a reply bogus. The cache keeps
	// the replies of the upstream whole, so FilterAAAA may change its answer
	// at any time, as when the default route of IPv6 comes or goes.
	//
	// FilterAAAA is called once per query and must be safe for concurrent
	// use.
	FilterAAAA func(ctx context.Context) bool

	// sized guards the one copy of CacheSize and MaxStale into cache, which the first flow makes.
	sized sync.Once
	cache cache

	// mu guards flows, the number of flows being served, links, the upstream conns by address, which last until no flow is served, flights, the DNS queries being asked upstream, and failed, when each server that failed to answer last did.
	mu      sync.Mutex
	flows   int
	links   map[string]*link
	flights map[origin]chan struct{}
	failed  map[string]time.Time
}

// mirrored returns the upstream of a query sent to the server at addressed: the name the cache keeps its replies under and the addresses of its servers.
func (h *Handler) mirrored(addressed string) (upstream string, servers []string) {
	if len(h.Upstreams) == 0 {
		return addressed, []string{addressed}
	}
	return strings.Join(h.Upstreams, " "), h.Upstreams
}

// answers returns the cache of h, sized by CacheSize.
func (h *Handler) answers() *cache {
	h.sized.Do(func() { h.cache.size, h.cache.keep = h.CacheSize, h.MaxStale })
	return &h.cache
}

func (h *Handler) maxInFlight() int {
	return positive.Or(h.MaxInFlight, 64)
}

func (h *Handler) idle() time.Duration {
	return positive.Or(h.IdleTimeout, 10*time.Second)
}

// ServeFlow accepts f, a UDP session or a TCP connection, and answers its DNS
// queries until it idles, its conn fails or ctx ends; a TCP connection is also
// served only until its client closed it and has every answer. It then closes
// the conn, and with the last flow served every upstream conn. It rejects the
// flows of other networks.
//
// Each query of a UDP session is answered from the server it was sent to,
// which the ReadFrom of the session returns, with a WriteTo from that address.
// The queries of a TCP connection are those to the server the client dialled,
// the target of f.
//
// The dials for a flow carry its client, as [netflow.ClientAddr] returns it.
func (h *Handler) ServeFlow(ctx context.Context, f netflow.Flow) {
	switch f.Network() {
	case "udp":
		conn, err := f.Accept()
		if err != nil {
			return
		}
		pc, ok := conn.(net.PacketConn)
		if !ok {
			conn.Close()
			return
		}
		ctx = netflow.WithClientAddr(ctx, net.UDPAddrFromAddrPort(f.Client()))
		h.serve(ctx, conn, func(ctx context.Context, s *session) { s.serveUDP(ctx, pc) })
	case "tcp":
		conn, err := f.Accept()
		if err != nil {
			return
		}
		ctx = netflow.WithClientAddr(ctx, net.TCPAddrFromAddrPort(f.Client()))
		h.serve(ctx, conn, func(ctx context.Context, s *session) { s.serveTCP(ctx, conn, f.Target().String()) })
	default:
		f.Reject()
	}
}

// serve runs answer on a session of conn, which it closes once answer returned or the session idled.
func (h *Handler) serve(ctx context.Context, conn io.Closer, answer func(context.Context, *session)) {
	defer conn.Close()
	h.enter()
	defer h.leave()
	ctx, cancel := context.WithCancel(ctx)
	s := &session{h: h, conn: conn, cancel: cancel, slots: make(chan struct{}, h.maxInFlight())}
	defer s.workers.Wait()
	defer s.end()
	stop := context.AfterFunc(ctx, s.end)
	defer stop()
	defer s.watch(h.idle())()
	answer(ctx, s)
}

// enter counts one more flow served.
func (h *Handler) enter() {
	h.mu.Lock()
	h.flows++
	h.mu.Unlock()
}

// leave counts one flow less and, with none left, ends every upstream conn and dial.
func (h *Handler) leave() {
	h.mu.Lock()
	h.flows--
	var links map[string]*link
	if h.flows == 0 {
		links, h.links = h.links, nil
	}
	h.mu.Unlock()
	for _, l := range links {
		l.cancel()
	}
}

// session is one conn being served.
type session struct {
	h    *Handler
	conn io.Closer
	// cancel ends the ctx of the answers.
	cancel context.CancelFunc
	ending sync.Once
	// slots holds one token per query awaiting its answer, each on a goroutine of workers.
	slots   chan struct{}
	workers sync.WaitGroup
	// touch pushes the idle end back.
	touch func()
}

// end closes the conn and gives up the answers awaited.
func (s *session) end() {
	s.ending.Do(func() {
		s.cancel()
		s.conn.Close()
	})
}

// watch ends s once d passes without a touch while no query awaits its answer; stop ends the watch.
func (s *session) watch(d time.Duration) (stop func() bool) {
	var touch func()
	set := make(chan struct{})
	touch, stop = idle.After(d, func() {
		<-set
		if len(s.slots) > 0 {
			touch()
			return
		}
		s.end()
	})
	close(set)
	s.touch = touch
	return stop
}

// maxUDPQuery is the most bytes read of a query over UDP: a session, which a client that takes a new port per query leaves behind with each, holds a buffer of them for as long as it lasts.
const maxUDPQuery = 4096

// serveUDP answers each datagram of the session, of which it reads up to maxUDPQuery bytes, from the server it was sent to.
func (s *session) serveUDP(ctx context.Context, pc net.PacketConn) {
	buf := make([]byte, maxUDPQuery)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		server, ok := addr.(*net.UDPAddr)
		if !ok {
			continue
		}
		query := bytes.Clone(buf[:n])
		upstream, servers := s.h.mirrored(server.AddrPort().String())
		s.dispatch(ctx, upstream, servers, query, false, func(reply []byte) error {
			_, err := pc.WriteTo(fit(reply, query), server)
			return err
		})
	}
}

// serveTCP answers each length-framed message of conn, which the client dialled to the server at addressed, in the order the answers come, and returns once the client closed its side and has them all.
func (s *session) serveTCP(ctx context.Context, conn net.Conn, addressed string) {
	upstream, servers := s.h.mirrored(addressed)
	var writing sync.Mutex
	for {
		query, err := readFrame(conn)
		if err != nil {
			break
		}
		if !s.dispatch(ctx, upstream, servers, query, true, func(reply []byte) error {
			writing.Lock()
			defer writing.Unlock()
			return writeFrame(conn, reply)
		}) {
			return
		}
	}
	s.workers.Wait()
}

// dispatch answers query on a worker holding a slot, writing the reply with write, touching s once it is written, and then refreshing a stale reply.
// Over a stream it waits for a slot until ctx ends, and a failed write ends s; else a query finding no slot is dropped, and a failed write loses only its reply.
// It reports whether query got a slot.
func (s *session) dispatch(ctx context.Context, upstream string, servers []string, query []byte, stream bool, write func(reply []byte) error) bool {
	s.touch()
	if stream {
		select {
		case s.slots <- struct{}{}:
		case <-ctx.Done():
			return false
		}
	} else {
		select {
		case s.slots <- struct{}{}:
		default:
			return false
		}
	}
	s.workers.Go(func() {
		defer func() { <-s.slots }()
		reply, refresh := s.h.answer(ctx, upstream, servers, query)
		if reply == nil {
			return
		}
		if err := write(reply); err == nil {
			s.touch()
		} else if stream {
			s.end()
			return
		}
		if refresh != nil {
			refresh()
		}
	})
	return true
}

// readFrame reads one message prefixed with its 2-byte big-endian length.
func readFrame(r io.Reader) ([]byte, error) {
	var size [2]byte
	if _, err := io.ReadFull(r, size[:]); err != nil {
		return nil, err
	}
	message := make([]byte, binary.BigEndian.Uint16(size[:]))
	if _, err := io.ReadFull(r, message); err != nil {
		return nil, err
	}
	return message, nil
}

// writeFrame writes message, of at most 65535 bytes, prefixed with its 2-byte big-endian length in one Write.
func writeFrame(w io.Writer, message []byte) error {
	_, err := w.Write(frame(message))
	return err
}

// frame returns a copy of message, of at most 65535 bytes, prefixed with its 2-byte big-endian length, as a stream carries it.
func frame(message []byte) []byte {
	return append(binary.BigEndian.AppendUint16(make([]byte, 0, 2+len(message)), uint16(len(message))), message...)
}
