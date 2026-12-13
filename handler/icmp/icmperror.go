package icmp

import (
	"encoding/binary"
	"net/netip"

	"github.com/wzshiming/netflow"
)

const (
	echoRequest4 = 8
	echoRequest6 = 128

	// protocolICMP4 and protocolICMP6 are the IP protocol numbers of ICMP and ICMPv6.
	protocolICMP4 = 1
	protocolICMP6 = 58
)

// errorOf returns the ICMPError of message, as a socket that is delivered every ICMP message read it, if it is an error about an echo request to target; with checkIdent, one under ident alone. ok is false for any other message, and for an error no [netflow.ICMPError] tells.
//
// The error, from whichever router met it, quotes the IP header of the request and the first 8 bytes of its echo message after its own 8 bytes: its type, code and checksum, and the 4 bytes of the rest of its header, as the MTU of a Packet Too Big error.
func errorOf(message []byte, target netip.Addr, ident uint16, checkIdent bool) (e netflow.ICMPError, ok bool) {
	if len(message) < headerSize {
		return netflow.ICMPError{}, false
	}
	rest := binary.BigEndian.Uint32(message[4:])
	quoted := message[headerSize:]
	var echo []byte
	if target.Is6() {
		if e, ok = netflow.ParseICMPv6(message[0], message[1], rest); !ok {
			return netflow.ICMPError{}, false
		}
		if len(quoted) < 40+headerSize || quoted[0]>>4 != 6 || quoted[6] != protocolICMP6 || netip.AddrFrom16([16]byte(quoted[24:40])) != target {
			return netflow.ICMPError{}, false
		}
		echo = quoted[40:]
		if echo[0] != echoRequest6 {
			return netflow.ICMPError{}, false
		}
	} else {
		if e, ok = netflow.ParseICMPv4(message[0], message[1], rest); !ok {
			return netflow.ICMPError{}, false
		}
		if len(quoted) < 20 || quoted[0]>>4 != 4 {
			return netflow.ICMPError{}, false
		}
		ihl := int(quoted[0]&0x0f) * 4
		if ihl < 20 || len(quoted) < ihl+headerSize || quoted[9] != protocolICMP4 || netip.AddrFrom4([4]byte(quoted[16:20])) != target {
			return netflow.ICMPError{}, false
		}
		echo = quoted[ihl:]
		if echo[0] != echoRequest4 {
			return netflow.ICMPError{}, false
		}
	}
	if checkIdent && binary.BigEndian.Uint16(echo[4:]) != ident {
		return netflow.ICMPError{}, false
	}
	return e, true
}
