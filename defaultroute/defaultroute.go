// Package defaultroute reports which interface holds the default route of a
// network, and when that changes: a move to another network takes the
// connections of the one before with it.
//
// It is a module of its own, which a program that keeps its sockets on the
// default interface requires without the rest of netflow.
package defaultroute

import (
	"errors"
	"net"
)

// ErrNoDefaultRoute is returned by [Interface] when no interface holds the
// default route of the network.
var ErrNoDefaultRoute = errors.New("defaultroute: no default route")

// Interface returns the interface holding the default route of network, which
// is "ip4" or "ip6".
//
// On Linux it is the interface of the route the kernel would use to reach a
// public address, so that policy rules and tables other than main count; when
// that route is not a default one, as a route a TUN device captures with is
// not, it is the interface of the main table's default route.
//
// Interface returns [ErrNoDefaultRoute] if no interface holds the default
// route, a [net.UnknownNetworkError] for another network, and an error
// matching [errors.ErrUnsupported] on a platform whose routes it cannot read.
func Interface(network string) (*net.Interface, error) {
	ipv6, err := isIPv6(network)
	if err != nil {
		return nil, err
	}
	return lookupInterface(ipv6)
}

// isIPv6 reports whether network is "ip6" and not "ip4"; any other is a net.UnknownNetworkError.
func isIPv6(network string) (bool, error) {
	switch network {
	case "ip4":
		return false, nil
	case "ip6":
		return true, nil
	}
	return false, net.UnknownNetworkError(network)
}

// networkOf returns the network of a family, "ip6" or else "ip4".
func networkOf(ipv6 bool) string {
	if ipv6 {
		return "ip6"
	}
	return "ip4"
}

// routeCandidate is one default route of a family with the state of the interface it leaves through.
type routeCandidate struct {
	Index       int
	RouteMetric uint32
	IfaceMetric uint32
	Up          bool
	Loopback    bool
}

// pickDefaultRoute returns the index of the usable candidate with the lowest route plus interface metric, ties going to the lowest index.
func pickDefaultRoute(candidates []routeCandidate) (int, error) {
	index, best, found := 0, uint64(0), false
	for _, c := range candidates {
		if !c.Up || c.Loopback {
			continue
		}
		metric := uint64(c.RouteMetric) + uint64(c.IfaceMetric)
		if !found || metric < best || (metric == best && c.Index < index) {
			index, best, found = c.Index, metric, true
		}
	}
	if !found {
		return 0, ErrNoDefaultRoute
	}
	return index, nil
}
