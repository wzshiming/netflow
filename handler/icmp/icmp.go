// Package icmp provides [netflow.Handler] implementations for ICMP echo
// sessions. A [Handler] relays the echo requests of a session to their target
// through an ICMP socket of the machine itself, and the echo replies and the
// ICMP errors about them back to the client, as no proxy carries ICMP. An
// [Echo] answers them itself.
//
// Register them on a [netflow.ServeMux] for the "icmp" network; the package
// registers nothing itself:
//
//	mux.Handle("icmp", "", &icmp.Handler{})
//	mux.Handle("icmp", "198.18.0.1", icmp.Echo{})
package icmp

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/internal/datagram"
	"github.com/wzshiming/netflow/internal/idle"
	"github.com/wzshiming/netflow/internal/positive"
)

var _ netflow.Handler = (*Handler)(nil)

// A Handler serves an ICMP echo session by sending its echo requests to their
// target from a socket of its own and the echo replies of the target, and the
// ICMP errors about the requests, back to the client. It
// rejects other flows.
//
// The socket is a datagram ICMP one, which Linux grants to the groups of
// net.ipv4.ping_group_range and macOS to everyone, else a raw one, which needs
// root or, on Windows, an administrator. A session whose socket cannot be
// opened is rejected.
//
// The zero value is a Handler ready to use. A Handler must not be copied after
// first use.
type Handler struct {
	// ListenConfig opens the raw socket, and its Control also runs on the
	// datagram one, as for network "ip4" or "ip6": a ListenConfig that
	// keeps its sockets out of the capture, as the bypass package of the
	// capture gives, does so for both. If nil, the zero [net.ListenConfig]
	// is used.
	ListenConfig *net.ListenConfig

	// IdleTimeout is how long a session may last without an echo request or
	// reply. If zero or negative, it is 30 seconds.
	IdleTimeout time.Duration

	// idents numbers the sessions, each sending its echo requests under its number where the kernel does not pick one.
	// The numbers start where seeded puts them, at random, so that the sessions of another Handler, or another process, on the same socket kind are unlikely to share them and take each other's replies.
	idents atomic.Uint32
	seeded sync.Once
	// open replaces openSocket in tests.
	open func(ctx context.Context, ipv6 bool) (*socket, error)
}

// socket is the ICMP socket of one session.
type socket struct {
	net.PacketConn
	// datagram tells a datagram socket, addressed by *net.UDPAddr, from a raw one, addressed by *net.IPAddr.
	datagram bool
	// kernelIdent tells that the kernel sends the echo requests under an identifier it picked for the socket and delivers only their replies, as Linux does on a datagram socket.
	// Any other socket is delivered the ICMP messages of every session, and must tell its own replies by identifier.
	kernelIdent bool
	// errQueue, if not nil, reads the ICMP errors the kernel queued apart from the messages of the socket, as Linux does for a datagram one, once a read failed with the error it reports of one, and reports those a netflow.ICMPError tells.
	// Any other socket reads the errors as messages.
	errQueue func(report func(netflow.ICMPError)) error
}

func (s *socket) addr(ip netip.Addr) net.Addr {
	if s.datagram {
		return &net.UDPAddr{IP: ip.AsSlice()}
	}
	return &net.IPAddr{IP: ip.AsSlice()}
}

// addrOf returns the IP address of a socket's peer.
func addrOf(addr net.Addr) netip.Addr {
	var ip net.IP
	switch addr := addr.(type) {
	case *net.UDPAddr:
		ip = addr.IP
	case *net.IPAddr:
		ip = addr.IP
	}
	parsed, _ := netip.AddrFromSlice(ip)
	return parsed.Unmap()
}

// openSocket opens a datagram ICMP socket of the family, else a raw one.
func (h *Handler) openSocket(ctx context.Context, ipv6 bool) (*socket, error) {
	lc := h.ListenConfig
	if lc == nil {
		lc = &net.ListenConfig{}
	}
	network, raw, address := "ip4", "ip4:1", "0.0.0.0"
	if ipv6 {
		network, raw, address = "ip6", "ip6:58", "::"
	}
	conn, datagramErr := datagramSocket(ipv6, func(c syscall.RawConn) error {
		if lc.Control == nil {
			return nil
		}
		return lc.Control(network, address, c)
	})
	if datagramErr == nil {
		errQueue, err := errorQueue(conn, ipv6)
		if err != nil {
			conn.Close()
			return nil, fmt.Errorf("icmp: open socket: %w", err)
		}
		return &socket{PacketConn: conn, datagram: true, kernelIdent: runtime.GOOS == "linux", errQueue: errQueue}, nil
	}
	conn, err := lc.ListenPacket(ctx, raw, address)
	if err != nil {
		return nil, fmt.Errorf("icmp: open socket: %w", errors.Join(datagramErr, err))
	}
	return &socket{PacketConn: conn}, nil
}

const (
	// headerSize is the size of an echo message's header: type, code, checksum, identifier and sequence number.
	headerSize = 8

	echoReply4 = 0
	echoReply6 = 129

	// defaultIdle is the IdleTimeout of a Handler or Echo left 0.
	defaultIdle = 30 * time.Second
)

// replyType returns the type of an echo reply from target.
func replyType(target netip.Addr) byte {
	if target.Unmap().Is6() {
		return echoReply6
	}
	return echoReply4
}

// ServeFlow opens the socket of the session f before accepting it, so that a
// failed open rejects the flow. It then relays until the session idles, its
// conn or socket fails or ctx ends, and closes both.
//
// An echo request the socket fails to send is lost alone. What comes back of
// the requests are their echo replies and the ICMP errors about them, from the
// target or a router on the way, which the session sends its client with the
// WriteICMP of its [netflow.ICMPConn] where it can: those a
// [netflow.ICMPError] tells, as [netflow.ParseICMPv4] and
// [netflow.ParseICMPv6] parse them, Destination Unreachable, Packet Too Big
// and Time Exceeded.
func (h *Handler) ServeFlow(ctx context.Context, f netflow.Flow) {
	icmpFlow, ok := netflow.AsICMP(f)
	if !ok {
		f.Reject()
		return
	}
	target := f.Target().Addr().Unmap()
	open := h.openSocket
	if h.open != nil {
		open = h.open
	}
	sock, err := open(netflow.WithClientAddr(ctx, &net.IPAddr{IP: f.Client().Addr().AsSlice()}), target.Is6())
	if err != nil {
		f.Reject()
		return
	}
	conn, err := icmpFlow.AcceptICMP()
	if err != nil {
		sock.Close()
		return
	}
	end := sync.OnceFunc(func() {
		conn.Close()
		sock.Close()
	})
	stop := context.AfterFunc(ctx, end)
	defer stop()
	touch, stopIdle := idle.After(positive.Or(h.IdleTimeout, defaultIdle), end)
	defer stopIdle()
	ident := h.nextIdent()

	var replies sync.WaitGroup
	defer replies.Wait()
	defer end()
	replies.Go(func() {
		defer end()
		reply := replyType(target)
		lender := datagram.LendFor(sock.PacketConn)
		defer lender.Close()
		sendError := func(e netflow.ICMPError) {
			touch()
			conn.WriteICMP(e)
		}
		for {
			// The message read last is handled: its buffer goes back before the wait for the next.
			lender.Done()
			message := lender.Get()
			n, from, err := sock.ReadFrom(message[:])
			if err != nil {
				// The kernel reports an error it queued, once, as the error of a read.
				if _, isErrno := errors.AsType[syscall.Errno](err); sock.errQueue != nil && isErrno && sock.errQueue(sendError) == nil {
					continue
				}
				return
			}
			if n < headerSize {
				continue
			}
			if !sock.kernelIdent {
				if e, ok := errorOf(message[:n], target, ident, true); ok {
					sendError(e)
					continue
				}
			}
			if message[0] != reply || addrOf(from) != target {
				continue
			}
			if !sock.kernelIdent && binary.BigEndian.Uint16(message[4:]) != ident {
				continue
			}
			touch()
			// The session puts the client's identifier back.
			if _, err := conn.Write(message[:n]); err != nil {
				return
			}
		}
	})

	to := sock.addr(target)
	lender := datagram.LendFor(conn)
	defer lender.Close()
	for {
		// The message read last is sent on: its buffer goes back before the wait for the next.
		lender.Done()
		message := lender.Get()
		n, err := conn.Read(message[:])
		if err != nil {
			return
		}
		if n < headerSize {
			continue
		}
		touch()
		binary.BigEndian.PutUint16(message[4:], ident)
		// The kernel computes an ICMPv6 checksum on any socket, an ICMPv4 one only on some.
		if !target.Is6() {
			binary.BigEndian.PutUint16(message[2:], 0)
			binary.BigEndian.PutUint16(message[2:], checksum(message[:n]))
		}
		sock.WriteTo(message[:n], to)
	}
}

// nextIdent returns the identifier of a new session: the one after the last, the first a random one.
func (h *Handler) nextIdent() uint16 {
	h.seeded.Do(func() { h.idents.Store(rand.Uint32()) })
	return uint16(h.idents.Add(1))
}

// checksum returns the Internet checksum of b, of RFC 1071: the complement of the ones' complement sum of its 16-bit words, an odd last byte padded with a zero.
func checksum(b []byte) uint16 {
	var sum uint32
	for ; len(b) >= 2; b = b[2:] {
		sum += uint32(binary.BigEndian.Uint16(b))
	}
	if len(b) == 1 {
		sum += uint32(b[0]) << 8
	}
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	return ^uint16(sum)
}
