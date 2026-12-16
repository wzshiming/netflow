// Package dns provides a [netflow.Handler] that is a mirror DNS server: it
// answers the DNS queries of the flows it serves, over UDP and over TCP, with
// what the upstream DNS server answers. It asks the upstream over TCP, so that
// DNS keeps working through a proxy that only carries TCP, unless told to ask
// it over UDP or TLS, and keeps the replies to answer later queries itself,
// also while the upstream is down.
//
// How it answers can be customised with a chain of [Middleware], each of which
// may answer a query itself, change it, as to ask other servers, or change the
// reply; [FilterA] and [FilterAAAA] are two, keeping the IPv4 or the IPv6
// addresses back from the clients.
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
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"slices"
	"sync"
	"time"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/idle"
	"github.com/wzshiming/netflow/internal/positive"
)

var _ netflow.Handler = (*Handler)(nil)

// A Handler serves a UDP session or a TCP connection as a DNS server that
// mirrors its upstream: every DNS query a client sends gets the answer of the
// upstream, which is the servers of Upstreams or else the server the client
// addressed, asked over TCP conns, or the UDP sockets or TLS conns Upstreams
// tells, dialled through DialContext, that all the flows served share. It
// rejects the flows of other networks.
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
// Over UDP, which loses a datagram without either end knowing, it is sent
// again after a second without a reply, then after two more, four and so on,
// and a reply the server truncated is asked again over TCP.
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
	// DialContext dials the upstream servers, with network "tcp", or "udp"
	// for those of Upstreams asked over UDP, whose conn is to carry each
	// Write in a datagram of its own and return one per Read, as a conn
	// [net.Dialer] dials does. Its ctx carries the client of the flow the
	// dial is for, as [netflow.ClientAddr] returns it, and the server dialled,
	// as [UpstreamOf] returns it. If nil, they are dialled with the zero
	// [net.Dialer].
	DialContext netflow.DialFunc

	// ListenPacket, if not nil, opens the sockets that the servers of
	// Upstreams asked over UDP and named by their IP address are asked from,
	// in place of DialContext: one of network "udp4" or "udp6" at ":0" for
	// each such server, of which only the datagrams from that server are
	// read. It is for a path whose UDP is a socket rather than a conn, as the
	// ListenPacket of a [netflow.PacketListener]. Its ctx carries the client
	// as that of DialContext does, and the server the socket is for, as
	// [UpstreamOf] returns it. A server named by its host name is still
	// dialled with DialContext, and so is one that ListenPacket fails with an
	// error that wraps [errors.ErrUnsupported], as one it has no socket for.
	ListenPacket netflow.ListenPacketFunc

	// Upstreams, if not empty, are the DNS servers mirrored, as one, for
	// every query, whichever server the client addressed; replies still come
	// back from that server. If empty, each addressed server is mirrored.
	//
	// Each is the host:port address of a server asked over TCP, or a URL
	// whose scheme tells how the server is asked, with the port 53 unless it
	// gives one:
	//   - tcp://host:port, over TCP, as a host:port alone;
	//   - udp://host:port, over UDP;
	//   - tls://host:port?sni=name, over TLS, port 853 unless given, the
	//     certificate of the server verified for name, or else for host; see
	//     TLSConfig.
	//
	// A server that cannot be named so, as one of another scheme, fails every
	// query sent to it. [ParseUpstream] parses a name, and [Upstream.String]
	// makes one.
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
	// or a dial and its TLS handshake not back, for this long is given up.
	// If zero or negative, it is 10 seconds.
	IdleTimeout time.Duration

	// TLSConfig, if not nil, is the TLS configuration of the servers of
	// Upstreams asked over TLS, of which each conn gets a clone with the
	// ServerName of its server. If nil, it is one of TLS 1.2 and later. A
	// session cache that the conns of the Handler share is set unless it has
	// a ClientSessionCache, so that a conn dialled after one closed resumes
	// its session without a full handshake.
	TLSConfig *tls.Config

	// CacheSize is the most replies the cache keeps to answer later DNS
	// queries with. If zero, it is 4096; if negative, the cache is
	// disabled.
	CacheSize int

	// MaxStale is how long past its lifetime a kept reply still answers,
	// while the upstream is asked for a new one or does not give one. If
	// zero, it is 24 hours; if negative, no reply answers past its
	// lifetime.
	MaxStale time.Duration

	// Middleware wraps, in turn, the Resolver that answers each query from
	// the cache and the upstream servers, the first outermost: it gets the
	// query first and the reply last. It is how a Handler is customised:
	// each may answer a query itself, as [FilterAAAA] does, change it before
	// it passes it on, as to ask other servers, or change the reply. The
	// cache keeps the replies of the upstream servers as they came, before
	// any Middleware changed them.
	//
	// Middleware must be set before the Handler serves a flow.
	Middleware []Middleware

	// sized guards the one copy of CacheSize and MaxStale into cache, which the first flow makes.
	sized sync.Once
	cache cache

	// sessionsOnce guards sessions, the TLS sessions the conns over TLS resume, which the first of them makes.
	sessionsOnce sync.Once
	sessions     tls.ClientSessionCache

	// chained guards chain, the Resolver of Middleware, which the first query builds.
	chained sync.Once
	chain   Resolver

	// mu guards flows, the number of flows being served, links, the upstream conns by address, which last until no flow is served, flights, the DNS queries being asked upstream, and failed, when each server that failed to answer last did.
	mu      sync.Mutex
	flows   int
	links   map[string]*link
	flights map[origin]chan struct{}
	failed  map[string]time.Time
}

// upstreams returns the servers to ask a query sent to the server at addressed, a slice a Resolver can append to without changing Upstreams.
func (h *Handler) upstreams(addressed string) []string {
	if len(h.Upstreams) == 0 {
		return []string{addressed}
	}
	return slices.Clip(h.Upstreams)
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
		udp, ok := netflow.AsUDP(f)
		if !ok {
			f.Reject()
			return
		}
		conn, err := udp.AcceptUDP()
		if err != nil {
			return
		}
		pc := net.PacketConn(conn)
		ctx = netflow.WithClientAddr(ctx, net.UDPAddrFromAddrPort(f.Client()))
		h.serve(ctx, conn, func(ctx context.Context, s *session) { s.serveUDP(ctx, pc) })
	case "tcp":
		tcp, ok := netflow.AsTCP(f)
		if !ok {
			f.Reject()
			return
		}
		conn, err := tcp.AcceptTCP()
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
		s.dispatch(ctx, server.AddrPort().String(), query, false, func(reply []byte) error {
			_, err := pc.WriteTo(fit(reply, query), server)
			return err
		})
	}
}

// serveTCP answers each length-framed message of conn, which the client dialled to the server at addressed, in the order the answers come, and returns once the client closed its side and has them all.
func (s *session) serveTCP(ctx context.Context, conn net.Conn, addressed string) {
	var writing sync.Mutex
	for {
		query, err := readFrame(conn)
		if err != nil {
			break
		}
		if !s.dispatch(ctx, addressed, query, true, func(reply []byte) error {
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
func (s *session) dispatch(ctx context.Context, addressed string, query []byte, stream bool, write func(reply []byte) error) bool {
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
		reply, refresh := s.h.answer(ctx, addressed, query)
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
	return AppendFrame(make([]byte, 0, 2+len(message)), message)
}

// AppendFrame appends message, a DNS message of at most 65535 bytes, to dst
// as DNS over TCP carries it, after its length in two big-endian bytes (RFC
// 1035 section 4.2.2), and returns the extended buffer.
func AppendFrame(dst, message []byte) []byte {
	return append(binary.BigEndian.AppendUint16(dst, uint16(len(message))), message...)
}

// CutFrame cuts the first message framed as [AppendFrame] frames it off b,
// returning it and the bytes after it, both slices of b. ok is false, and rest
// is b, while b does not hold a whole frame yet: a program that reads a stream
// in pieces appends the next piece to rest and cuts again.
func CutFrame(b []byte) (message, rest []byte, ok bool) {
	if len(b) < 2 {
		return nil, b, false
	}
	size := int(binary.BigEndian.Uint16(b))
	if len(b) < 2+size {
		return nil, b, false
	}
	return b[2 : 2+size], b[2+size:], true
}
