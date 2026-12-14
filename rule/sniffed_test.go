package rule

import (
	"testing"

	"github.com/wzshiming/netflow/sniff"
)

// TestProtocolsOfSniff checks that the protocols of the rules are those package sniff tells, by the same names, which the capture converts its Protocol to: package rule names them itself, so as not to import sniff and what sniff reads the protocols with.
func TestProtocolsOfSniff(t *testing.T) {
	for _, tt := range []struct {
		rule  Protocol
		sniff sniff.Protocol
	}{
		{Unknown, sniff.Unknown},
		{TLS, sniff.TLS},
		{HTTP, sniff.HTTP},
		{HTTP2, sniff.HTTP2},
		{SSH, sniff.SSH},
		{SOCKS4, sniff.SOCKS4},
		{SOCKS5, sniff.SOCKS5},
		{QUIC, sniff.QUIC},
	} {
		if got := Protocol(tt.sniff); got != tt.rule {
			t.Errorf("Protocol(sniff.%s) = %q, want %q", tt.rule, got, tt.rule)
		}
		if _, ok := tt.rule.info(); !ok {
			t.Errorf("protocol %q of package sniff is none a rule names", tt.rule)
		}
	}
	if len(protocols) != 8 {
		t.Errorf("rules name %d protocols, want the 8 package sniff tells", len(protocols))
	}
}
