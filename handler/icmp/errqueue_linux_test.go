package icmp

import (
	"testing"

	"github.com/wzshiming/netflow"
)

func TestExtendedErrCodeTellsTheDestinationUnreachableErrors(t *testing.T) {
	for _, tt := range []struct {
		name string
		data []byte
		code netflow.UnreachableCode
		ok   bool
	}{
		{"icmp host", []byte{113, 0, 0, 0, soEEOriginICMP, unreachable4, 1, 0}, netflow.HostUnreachable, true},
		{"icmpv6 port", []byte{111, 0, 0, 0, soEEOriginICMP6, unreachable6, 4, 0}, netflow.PortUnreachable, true},
		{"icmp time exceeded", []byte{113, 0, 0, 0, soEEOriginICMP, 11, 0, 0}, 0, false},
		{"icmpv6 code of icmp", []byte{111, 0, 0, 0, soEEOriginICMP6, unreachable4, 1, 0}, 0, false},
		{"a local error", []byte{90, 0, 0, 0, 1, 0, 0, 0}, 0, false},
		{"fragmentation needed", []byte{90, 0, 0, 0, soEEOriginICMP, unreachable4, 4, 0}, 0, false},
		{"too short", []byte{113, 0, 0, 0, soEEOriginICMP, unreachable4}, 0, false},
	} {
		if code, ok := extendedErrCode(tt.data); code != tt.code || ok != tt.ok {
			t.Errorf("extendedErrCode(%s) = %v, %v; want %v, %v", tt.name, code, ok, tt.code, tt.ok)
		}
	}
}
