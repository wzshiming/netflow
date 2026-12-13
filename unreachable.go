package netflow

import "strconv"

// An UnreachableCode is why a flow is unreachable, as a Destination
// Unreachable error, an [ICMPError] of [Unreachable], tells its client. Its
// value is no ICMP code: those of ICMP and ICMPv6 differ, and the ICMPv4 and
// ICMPv6 of the ICMPError return them.
type UnreachableCode uint8

const (
	// NetUnreachable tells that no route leads to the network of the
	// target: ICMP code 0, ICMPv6 code 0, no route to destination.
	NetUnreachable UnreachableCode = iota + 1
	// HostUnreachable tells that the target cannot be reached: ICMP code 1,
	// ICMPv6 code 3, address unreachable.
	HostUnreachable
	// PortUnreachable tells that nothing listens on the port of the target:
	// ICMP code 3, ICMPv6 code 4. A client refused a UDP session with it
	// learns at once, where a dropped one waits for a timeout.
	PortUnreachable
	// AdminProhibited tells that a filter forbids the flow: ICMP code 13,
	// communication administratively prohibited, ICMPv6 code 1.
	AdminProhibited
)

// icmpv4 returns the code of an ICMP Destination Unreachable error, type 3,
// that tells c; ok is false for a c other than the constants.
func (c UnreachableCode) icmpv4() (code uint8, ok bool) {
	switch c {
	case NetUnreachable:
		return 0, true
	case HostUnreachable:
		return 1, true
	case PortUnreachable:
		return 3, true
	case AdminProhibited:
		return 13, true
	}
	return 0, false
}

// icmpv6 returns the code of an ICMPv6 Destination Unreachable error, type
// 1, that tells c; ok is false for a c other than the constants.
func (c UnreachableCode) icmpv6() (code uint8, ok bool) {
	switch c {
	case NetUnreachable:
		return 0, true
	case HostUnreachable:
		return 3, true
	case PortUnreachable:
		return 4, true
	case AdminProhibited:
		return 1, true
	}
	return 0, false
}

// String returns the name of c: "net", "host", "port" or "prohibited".
func (c UnreachableCode) String() string {
	switch c {
	case NetUnreachable:
		return "net"
	case HostUnreachable:
		return "host"
	case PortUnreachable:
		return "port"
	case AdminProhibited:
		return "prohibited"
	}
	return "UnreachableCode(" + strconv.Itoa(int(c)) + ")"
}
