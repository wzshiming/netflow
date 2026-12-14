//go:build linux

package defaultroute

import "github.com/wzshiming/netflow/defaultroute/internal/netlink"

// openRouteEvents subscribes over netlink to link, route and policy rule changes, all of which may move the default route.
func openRouteEvents() (routeEvents, error) {
	m, err := netlink.Subscribe(netlink.RouteGroups)
	if err != nil {
		return nil, err
	}
	return m, nil
}
