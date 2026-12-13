package icmp

import (
	"encoding/binary"
	"syscall"
	"testing"

	"github.com/wzshiming/netflow"
)

// extendedErrData returns the struct sock_extended_err of errno, origin, type, code and info.
func extendedErrData(errno syscall.Errno, origin, typ, code uint8, info uint32) []byte {
	data := make([]byte, 16)
	binary.NativeEndian.PutUint32(data, uint32(errno))
	data[4], data[5], data[6] = origin, typ, code
	binary.NativeEndian.PutUint32(data[8:], info)
	return data
}

func TestExtendedErrTellsTheICMPErrors(t *testing.T) {
	for _, tt := range []struct {
		name string
		data []byte
		e    netflow.ICMPError
		ok   bool
	}{
		{"icmp host", extendedErrData(syscall.EHOSTUNREACH, soEEOriginICMP, 3, 1, 0), netflow.Unreachable(netflow.HostUnreachable), true},
		{"icmpv6 port", extendedErrData(syscall.ECONNREFUSED, soEEOriginICMP6, 1, 4, 0), netflow.Unreachable(netflow.PortUnreachable), true},
		{"icmp fragmentation needed", extendedErrData(syscall.EMSGSIZE, soEEOriginICMP, 3, 4, 1400), netflow.PacketTooBig(1400), true},
		{"icmpv6 packet too big", extendedErrData(syscall.EMSGSIZE, soEEOriginICMP6, 2, 0, 1400), netflow.PacketTooBig(1400), true},
		{"icmp time exceeded", extendedErrData(syscall.EHOSTUNREACH, soEEOriginICMP, 11, 0, 0), netflow.TimeExceeded(), true},
		{"a local packet too big", extendedErrData(syscall.EMSGSIZE, soEEOriginLocal, 0, 0, 1280), netflow.PacketTooBig(1280), true},
		{"another local error", extendedErrData(syscall.ENOBUFS, soEEOriginLocal, 0, 0, 0), netflow.ICMPError{}, false},
		{"icmp parameter problem", extendedErrData(syscall.EPROTO, soEEOriginICMP, 12, 0, 0), netflow.ICMPError{}, false},
		{"too short", extendedErrData(syscall.EHOSTUNREACH, soEEOriginICMP, 3, 1, 0)[:8], netflow.ICMPError{}, false},
	} {
		if e, ok := extendedErr(tt.data); e != tt.e || ok != tt.ok {
			t.Errorf("extendedErr(%s) = %v, %v; want %v, %v", tt.name, e, ok, tt.e, tt.ok)
		}
	}
}
