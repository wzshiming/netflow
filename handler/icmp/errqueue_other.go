//go:build !linux

package icmp

import (
	"net"

	"github.com/wzshiming/netflow"
)

// errorQueue returns nil: a datagram ICMP socket outside Linux, as a raw one,
// is delivered the ICMP errors as messages of their own.
func errorQueue(net.PacketConn, bool) (func(report func(netflow.UnreachableCode)) error, error) {
	return nil, nil
}
