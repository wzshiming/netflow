package netflow

import "strconv"

// An ICMPError is an error ICMP and ICMPv6 report about a packet, which a
// client can be sent about a flow or what it sent on: a Destination
// Unreachable error of an [UnreachableCode], a Packet Too Big error of an MTU
// or a Time Exceeded error. [Unreachable], [PacketTooBig] and [TimeExceeded]
// return them; the zero ICMPError is none.
//
// An ICMPError is also an error, which a dialer or a conn can return, wrapped
// or not, to tell a relay what refused its target, for the relay to tell the
// client: [ICMPErrorOf] finds it, and [RefuseFor] refuses a flow with it.
type ICMPError struct {
	kind icmpErrorKind
	code UnreachableCode
	mtu  uint32
}

type icmpErrorKind uint8

const (
	unreachableKind icmpErrorKind = iota + 1
	packetTooBigKind
	timeExceededKind
)

const (
	// The types of the ICMP errors, and the Fragmentation Needed code of ICMP's Destination Unreachable.
	icmpv4Unreachable  = 3
	icmpv4FragNeeded   = 4
	icmpv4TimeExceeded = 11
	icmpv6Unreachable  = 1
	icmpv6PacketTooBig = 2
	icmpv6TimeExceeded = 3

	// minMTU4 and minMTU6 are the least MTU of a link of IPv4, of RFC 791, and of IPv6, of RFC 8200.
	minMTU4 = 68
	minMTU6 = 1280
)

// Unreachable returns the Destination Unreachable error of code.
func Unreachable(code UnreachableCode) ICMPError {
	return ICMPError{kind: unreachableKind, code: code}
}

// PacketTooBig returns the error that a packet was larger than the MTU of a
// link on its way: ICMPv6's Packet Too Big and ICMP's Destination Unreachable
// of code 4, Fragmentation Needed, which tell the sender to send smaller
// packets, for its path MTU discovery.
func PacketTooBig(mtu uint32) ICMPError {
	return ICMPError{kind: packetTooBigKind, mtu: mtu}
}

// TimeExceeded returns the Time Exceeded error of a packet whose time to live,
// or hop limit, ran out on its way: code 0 of ICMP and ICMPv6.
func TimeExceeded() ICMPError {
	return ICMPError{kind: timeExceededKind}
}

// Unreachable returns the code of a Destination Unreachable error; ok is false
// for another error.
func (e ICMPError) Unreachable() (code UnreachableCode, ok bool) {
	return e.code, e.kind == unreachableKind
}

// PacketTooBig returns the MTU of a Packet Too Big error; ok is false for
// another error.
func (e ICMPError) PacketTooBig() (mtu uint32, ok bool) {
	return e.mtu, e.kind == packetTooBigKind
}

// TimeExceeded reports whether e is a Time Exceeded error.
func (e ICMPError) TimeExceeded() bool { return e.kind == timeExceededKind }

// ICMPv4 returns the type, code and rest of the header, the 4 bytes after the
// checksum as a big-endian number, of the ICMP message of e. ok is false for
// an e ICMP cannot tell: none, one of a code other than the constants of
// [UnreachableCode], or one of an MTU less than 68 or past 65535.
func (e ICMPError) ICMPv4() (typ, code uint8, rest uint32, ok bool) {
	switch e.kind {
	case unreachableKind:
		code, ok := e.code.ICMPv4()
		return icmpv4Unreachable, code, 0, ok
	case packetTooBigKind:
		return icmpv4Unreachable, icmpv4FragNeeded, e.mtu, e.mtu >= minMTU4 && e.mtu <= 0xffff
	case timeExceededKind:
		return icmpv4TimeExceeded, 0, 0, true
	}
	return 0, 0, 0, false
}

// ICMPv6 returns the type, code and rest of the header, the 4 bytes after the
// checksum as a big-endian number, of the ICMPv6 message of e. ok is false for
// an e ICMPv6 cannot tell: none, one of a code other than the constants of
// [UnreachableCode], or one of an MTU less than 1280.
func (e ICMPError) ICMPv6() (typ, code uint8, rest uint32, ok bool) {
	switch e.kind {
	case unreachableKind:
		code, ok := e.code.ICMPv6()
		return icmpv6Unreachable, code, 0, ok
	case packetTooBigKind:
		return icmpv6PacketTooBig, 0, e.mtu, e.mtu >= minMTU6
	case timeExceededKind:
		return icmpv6TimeExceeded, 0, 0, true
	}
	return 0, 0, 0, false
}

// ParseICMPv4 returns the ICMPError of an ICMP message of typ and code, and
// rest, the 4 bytes after its checksum as a big-endian number. ok is false
// for a message no ICMPError tells: one that is no error, an error of another
// type or code, or a Fragmentation Needed error that tells no MTU.
//
// The codes of Destination Unreachable map to the UnreachableCode that tells
// them best: 0, 6 and 11 to [NetUnreachable], 1, 7 and 12 to
// [HostUnreachable], 3 to [PortUnreachable] and 9, 10 and 13 to
// [AdminProhibited].
func ParseICMPv4(typ, code uint8, rest uint32) (e ICMPError, ok bool) {
	switch typ {
	case icmpv4Unreachable:
		if code == icmpv4FragNeeded {
			mtu := rest & 0xffff
			return PacketTooBig(mtu), mtu != 0
		}
		var c UnreachableCode
		switch code {
		case 0, 6, 11: // net unreachable, net unknown, net unreachable for TOS
			c = NetUnreachable
		case 1, 7, 12: // host unreachable, host unknown, host unreachable for TOS
			c = HostUnreachable
		case 3:
			c = PortUnreachable
		case 9, 10, 13: // net, host and communication administratively prohibited
			c = AdminProhibited
		default:
			return ICMPError{}, false
		}
		return Unreachable(c), true
	case icmpv4TimeExceeded:
		return TimeExceeded(), code == 0
	}
	return ICMPError{}, false
}

// ParseICMPv6 returns the ICMPError of an ICMPv6 message, as [ParseICMPv4]
// does of an ICMP one. The codes of Destination Unreachable map to the
// UnreachableCode that tells them best: 0 and 2 to [NetUnreachable], 3 to
// [HostUnreachable], 4 to [PortUnreachable] and 1, 5 and 6 to
// [AdminProhibited].
func ParseICMPv6(typ, code uint8, rest uint32) (e ICMPError, ok bool) {
	switch typ {
	case icmpv6Unreachable:
		var c UnreachableCode
		switch code {
		case 0, 2: // no route, beyond the scope of the source address
			c = NetUnreachable
		case 3:
			c = HostUnreachable
		case 4:
			c = PortUnreachable
		case 1, 5, 6: // administratively prohibited, source address failed policy, reject route
			c = AdminProhibited
		default:
			return ICMPError{}, false
		}
		return Unreachable(c), true
	case icmpv6PacketTooBig:
		return PacketTooBig(rest), code == 0 && rest != 0
	case icmpv6TimeExceeded:
		return TimeExceeded(), code == 0
	}
	return ICMPError{}, false
}

// Error returns what e tells: "unreachable (port)", "packet too big (mtu
// 1400)" or "time exceeded".
func (e ICMPError) Error() string {
	switch e.kind {
	case unreachableKind:
		return "unreachable (" + e.code.String() + ")"
	case packetTooBigKind:
		return "packet too big (mtu " + strconv.FormatUint(uint64(e.mtu), 10) + ")"
	case timeExceededKind:
		return "time exceeded"
	}
	return "no ICMP error"
}
