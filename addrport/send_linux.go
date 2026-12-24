//go:build linux && !386 && !s390x

package addrport

import (
	"net/netip"
	"unsafe"

	"golang.org/x/sys/unix"
)

// send sends p through fd, an IPv4 socket if is4, to to, or to its peer without one. unix.Sendto would allocate to.
func send(fd uintptr, p []byte, to netip.AddrPort, is4 bool) error {
	var (
		none byte
		sa   unix.RawSockaddrInet6
		name *unix.RawSockaddrInet6
		size uintptr
	)
	data := &none
	if len(p) != 0 {
		data = &p[0]
	}
	switch {
	case !to.IsValid():
	case is4:
		sa4 := (*unix.RawSockaddrInet4)(unsafe.Pointer(&sa))
		sa4.Family, sa4.Addr = unix.AF_INET, to.Addr().Unmap().As4()
		setPort(&sa4.Port, to.Port())
		name, size = &sa, unix.SizeofSockaddrInet4
	default:
		sa.Family, sa.Addr = unix.AF_INET6, to.Addr().As16()
		setPort(&sa.Port, to.Port())
		name, size = &sa, unix.SizeofSockaddrInet6
	}
	_, _, errno := unix.Syscall6(unix.SYS_SENDTO, fd, uintptr(unsafe.Pointer(data)), uintptr(len(p)), unix.MSG_DONTWAIT, uintptr(unsafe.Pointer(name)), size)
	if errno != 0 {
		return errno
	}
	return nil
}

// setPort sets p, which is in network byte order, to port.
func setPort(p *uint16, port uint16) {
	b := (*[2]byte)(unsafe.Pointer(p))
	b[0], b[1] = byte(port>>8), byte(port)
}
