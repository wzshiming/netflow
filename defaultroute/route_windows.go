//go:build windows

package defaultroute

import (
	"net"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

// lookupInterface returns the interface holding the family's default route, or ErrNoDefaultRoute when there is none.
func lookupInterface(ipv6 bool) (*net.Interface, error) {
	family := winipcfg.AddressFamily(windows.AF_INET)
	if ipv6 {
		family = windows.AF_INET6
	}
	rows, err := winipcfg.GetIPForwardTable2(family)
	if err != nil {
		return nil, err
	}
	var candidates []routeCandidate
	for _, row := range rows {
		if row.DestinationPrefix.PrefixLength != 0 {
			continue
		}
		candidates = append(candidates, defaultRouteCandidate(row, family))
	}
	index, err := pickDefaultRoute(candidates)
	if err != nil {
		return nil, err
	}
	return net.InterfaceByIndex(index)
}

// defaultRouteCandidate leaves the candidate down when its interface vanished between the table read and the lookups.
func defaultRouteCandidate(row winipcfg.MibIPforwardRow2, family winipcfg.AddressFamily) routeCandidate {
	c := routeCandidate{Index: int(row.InterfaceIndex), RouteMetric: row.Metric}
	ifRow, err := row.InterfaceLUID.Interface()
	if err != nil {
		return c
	}
	ipRow, err := row.InterfaceLUID.IPInterface(family)
	if err != nil {
		return c
	}
	c.IfaceMetric = ipRow.Metric
	c.Up = ifRow.OperStatus == winipcfg.IfOperStatusUp
	c.Loopback = ifRow.Type == winipcfg.IfTypeSoftwareLoopback
	return c
}
