//go:build !linux && !darwin && !freebsd && !netbsd && !openbsd && !dragonfly

package addrport

import (
	"errors"
	"net"
	"net/netip"
)

// tryWriteUDP fails: a send here starts, and its end is then waited for.
func tryWriteUDP(*net.UDPConn, []byte, netip.AddrPort) (int, error) {
	return 0, errors.ErrUnsupported
}
