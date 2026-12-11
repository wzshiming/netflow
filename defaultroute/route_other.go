//go:build !darwin && !linux && !windows

package defaultroute

import (
	"errors"
	"net"
)

// lookupInterface returns errors.ErrUnsupported on this platform.
func lookupInterface(ipv6 bool) (*net.Interface, error) {
	return nil, errors.ErrUnsupported
}
