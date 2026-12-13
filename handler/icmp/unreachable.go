package icmp

import (
	"encoding/binary"
	"net/netip"

	"github.com/wzshiming/netflow"
)

const (
	echoRequest4 = 8
	echoRequest6 = 128

	unreachable4 = 3
	unreachable6 = 1

	// protocolICMP4 and protocolICMP6 are the IP protocol numbers of ICMP and ICMPv6.
	protocolICMP4 = 1
	protocolICMP6 = 58
)

// unreachableOf returns the code of message, as a socket that is delivered every ICMP message read it, if it is a Destination Unreachable error about an echo request to target; with checkIdent, one under ident alone. ok is false for any other message, and for an error of a code no [netflow.UnreachableCode] tells.
//
// The error, from whichever router met it, quotes the IP header of the request and the first 8 bytes of its echo message after its own 8 bytes.
func unreachableOf(message []byte, target netip.Addr, ident uint16, checkIdent bool) (code netflow.UnreachableCode, ok bool) {
	if len(message) < headerSize {
		return 0, false
	}
	quoted := message[headerSize:]
	var echo []byte
	if target.Is6() {
		if message[0] != unreachable6 || len(quoted) < 40+headerSize || quoted[0]>>4 != 6 || quoted[6] != protocolICMP6 || netip.AddrFrom16([16]byte(quoted[24:40])) != target {
			return 0, false
		}
		echo = quoted[40:]
		if echo[0] != echoRequest6 {
			return 0, false
		}
		code, ok = codeOf6(message[1])
	} else {
		if message[0] != unreachable4 || len(quoted) < 20 || quoted[0]>>4 != 4 {
			return 0, false
		}
		ihl := int(quoted[0]&0x0f) * 4
		if ihl < 20 || len(quoted) < ihl+headerSize || quoted[9] != protocolICMP4 || netip.AddrFrom4([4]byte(quoted[16:20])) != target {
			return 0, false
		}
		echo = quoted[ihl:]
		if echo[0] != echoRequest4 {
			return 0, false
		}
		code, ok = codeOf4(message[1])
	}
	if checkIdent && binary.BigEndian.Uint16(echo[4:]) != ident {
		return 0, false
	}
	return code, ok
}

// codeOf4 returns the UnreachableCode of the code of an ICMP Destination Unreachable error, of RFC 792 and RFC 1812; ok is false for a code it has none of, as fragmentation needed.
func codeOf4(code byte) (netflow.UnreachableCode, bool) {
	switch code {
	case 0, 6, 11: // net unreachable, net unknown, net unreachable for TOS
		return netflow.NetUnreachable, true
	case 1, 7, 12: // host unreachable, host unknown, host unreachable for TOS
		return netflow.HostUnreachable, true
	case 3: // port unreachable
		return netflow.PortUnreachable, true
	case 9, 10, 13: // net, host and communication administratively prohibited
		return netflow.AdminProhibited, true
	}
	return 0, false
}

// codeOf6 returns the UnreachableCode of the code of an ICMPv6 Destination Unreachable error, of RFC 4443; ok is false for a code it has none of.
func codeOf6(code byte) (netflow.UnreachableCode, bool) {
	switch code {
	case 0, 2: // no route, beyond the scope of the source address
		return netflow.NetUnreachable, true
	case 3: // address unreachable
		return netflow.HostUnreachable, true
	case 4: // port unreachable
		return netflow.PortUnreachable, true
	case 1, 5, 6: // administratively prohibited, source address failed policy, reject route
		return netflow.AdminProhibited, true
	}
	return 0, false
}
