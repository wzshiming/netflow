//go:build darwin

package defaultroute

import (
	"net"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

// lookupInterface returns the interface holding the family's default route, or ErrNoDefaultRoute when there is none.
func lookupInterface(ipv6 bool) (*net.Interface, error) {
	rib, err := route.FetchRIB(family(ipv6), route.RIBTypeRoute, 0)
	if err != nil {
		return nil, err
	}
	msgs, err := route.ParseRIB(route.RIBTypeRoute, rib)
	if err != nil {
		return nil, err
	}
	index, err := defaultRouteIndex(msgs, ipv6)
	if err != nil {
		return nil, err
	}
	return net.InterfaceByIndex(index)
}

// family returns the address family of IPv6 or else IPv4.
func family(ipv6 bool) int {
	if ipv6 {
		return unix.AF_INET6
	}
	return unix.AF_INET
}

func defaultRouteIndex(msgs []route.Message, ipv6 bool) (int, error) {
	af := family(ipv6)
	index, found := 0, false
	for _, msg := range msgs {
		m, ok := msg.(*route.RouteMessage)
		// RTF_IFSCOPE defaults only serve sockets already bound to their interface.
		if !ok || m.Flags&unix.RTF_UP == 0 || m.Flags&(unix.RTF_IFSCOPE|unix.RTF_HOST) != 0 {
			continue
		}
		if len(m.Addrs) <= unix.RTAX_DST || !zeroAddr(m.Addrs[unix.RTAX_DST]) || m.Addrs[unix.RTAX_DST].Family() != af {
			continue
		}
		if len(m.Addrs) > unix.RTAX_NETMASK && m.Addrs[unix.RTAX_NETMASK] != nil && !zeroAddr(m.Addrs[unix.RTAX_NETMASK]) {
			continue
		}
		if m.Flags&unix.RTF_GATEWAY != 0 {
			return m.Index, nil
		}
		// A /0 without a gateway is point-to-point and only used when no gateway default exists.
		if !found {
			index, found = m.Index, true
		}
	}
	if !found {
		return 0, ErrNoDefaultRoute
	}
	return index, nil
}

func zeroAddr(a route.Addr) bool {
	switch a := a.(type) {
	case *route.Inet4Addr:
		return a.IP == [4]byte{}
	case *route.Inet6Addr:
		return a.IP == [16]byte{}
	}
	return false
}
