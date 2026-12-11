//go:build windows

package defaultroute

import (
	"net"
	"unsafe"

	"golang.org/x/sys/windows"
)

// lookupInterface returns the interface holding the family's default route, or ErrNoDefaultRoute when there is none.
func lookupInterface(ipv6 bool) (*net.Interface, error) {
	family := uint16(windows.AF_INET)
	if ipv6 {
		family = windows.AF_INET6
	}
	var table *windows.MibIpForwardTable2
	if err := windows.GetIpForwardTable2(family, &table); err != nil {
		return nil, err
	}
	defer windows.FreeMibTable(unsafe.Pointer(table))
	var candidates []routeCandidate
	for _, row := range table.Rows() {
		if row.DestinationPrefix.PrefixLength != 0 {
			continue
		}
		candidates = append(candidates, defaultRouteCandidate(&row, family))
	}
	index, err := pickDefaultRoute(candidates)
	if err != nil {
		return nil, err
	}
	return net.InterfaceByIndex(index)
}

// defaultRouteCandidate leaves the candidate down when its interface vanished between the table read and the lookups.
func defaultRouteCandidate(row *windows.MibIpForwardRow2, family uint16) routeCandidate {
	c := routeCandidate{Index: int(row.InterfaceIndex), RouteMetric: row.Metric}
	ifRow := windows.MibIfRow2{InterfaceLuid: row.InterfaceLuid}
	if err := windows.GetIfEntry2Ex(windows.MibIfEntryNormal, &ifRow); err != nil {
		return c
	}
	ipRow := windows.MibIpInterfaceRow{Family: family, InterfaceLuid: row.InterfaceLuid}
	if err := windows.GetIpInterfaceEntry(&ipRow); err != nil {
		return c
	}
	c.IfaceMetric = ipRow.Metric
	c.Up = ifRow.OperStatus == windows.IfOperStatusUp
	c.Loopback = ifRow.Type == windows.IF_TYPE_SOFTWARE_LOOPBACK
	return c
}
