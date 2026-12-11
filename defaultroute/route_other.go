//go:build !darwin && !linux && !windows

package defaultroute

import (
	"errors"
	"net"
)

// Interface returns errors.ErrUnsupported on this platform.
func Interface(ipv6 bool) (*net.Interface, error) {
	return nil, errors.ErrUnsupported
}
