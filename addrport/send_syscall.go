//go:build (linux && (386 || s390x)) || darwin || freebsd || netbsd || openbsd || dragonfly

package addrport

import (
	"net/netip"

	"golang.org/x/sys/unix"
)

// send sends p through fd, an IPv4 socket if is4, to to, or to its peer without one.
func send(fd uintptr, p []byte, to netip.AddrPort, is4 bool) error {
	switch {
	case !to.IsValid():
		return unix.Send(int(fd), p, unix.MSG_DONTWAIT)
	case is4:
		return unix.Sendto(int(fd), p, unix.MSG_DONTWAIT, &unix.SockaddrInet4{Port: int(to.Port()), Addr: to.Addr().Unmap().As4()})
	}
	return unix.Sendto(int(fd), p, unix.MSG_DONTWAIT, &unix.SockaddrInet6{Port: int(to.Port()), Addr: to.Addr().As16()})
}
