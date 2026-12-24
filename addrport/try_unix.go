//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly

package addrport

import (
	"net"
	"net/netip"
	"os"
	"sync"

	"golang.org/x/sys/unix"
)

// sending is a datagram tryWriteUDP sends. It is kept for the next, with its func, so that neither is allocated.
type sending struct {
	p []byte
	// to is where to, the zero AddrPort for the peer of a connected socket.
	to  netip.AddrPort
	is4 bool
	err error
	// send sends the datagram through fd.
	send func(fd uintptr)
}

var sendings = sync.Pool{New: func() any {
	s := &sending{}
	s.send = func(fd uintptr) {
		for {
			if s.err = send(fd, s.p, s.to, s.is4); s.err != unix.EINTR {
				return
			}
		}
	}
	return s
}}

// tryWriteUDP is TryWriteTo for a socket.
func tryWriteUDP(conn *net.UDPConn, p []byte, addr netip.AddrPort) (int, error) {
	local, _ := conn.LocalAddr().(*net.UDPAddr)
	is4 := local.AddrPort().Addr().Is4()
	if addr.IsValid() && (addr.Addr().Zone() != "" || is4 && !addr.Addr().Unmap().Is4()) {
		// A zone takes a lookup, and the other is an error that WriteTo tells.
		return 0, ErrWouldBlock
	}
	raw, err := conn.SyscallConn()
	if err != nil {
		return 0, err
	}
	s := sendings.Get().(*sending)
	s.p, s.to, s.is4 = p, addr, is4
	// Control does not wait for a write under way, as Write does.
	err = raw.Control(s.send)
	sent := s.err
	s.p, s.err = nil, nil
	sendings.Put(s)
	switch {
	case err != nil:
		return 0, err
	case sent == unix.EAGAIN:
		return 0, ErrWouldBlock
	case sent != nil:
		failed := &net.OpError{Op: "write", Net: "udp", Source: conn.LocalAddr(), Err: os.NewSyscallError("sendto", sent)}
		if addr.IsValid() {
			failed.Addr = net.UDPAddrFromAddrPort(addr)
		}
		return 0, failed
	}
	return len(p), nil
}
