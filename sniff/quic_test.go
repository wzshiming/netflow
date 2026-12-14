package sniff

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/flowtest"
)

var testQUICTarget = netip.MustParseAddrPort("93.184.216.34:443")

func TestHandlerServesOtherUDPAtOnce(t *testing.T) {
	session := flowtest.NewSession(testClient, testQUICTarget)
	other := netip.MustParseAddrPort("8.8.8.8:53")
	session.Send([]byte("dns query"), testQUICTarget)
	session.Send([]byte("to another"), other)
	got := make(chan []string, 1)
	h := &Handler{Timeout: testWait, Handler: netflow.HandlerFunc(func(ctx context.Context, f netflow.Flow) {
		conn, err := netflow.Accept(f)
		if err != nil {
			t.Error(err)
			return
		}
		pc := conn.(net.PacketConn)
		var read []string
		for range 2 {
			b := make([]byte, 100)
			n, addr, err := pc.ReadFrom(b)
			if err != nil {
				t.Error(err)
				break
			}
			read = append(read, string(b[:n])+" "+addr.String())
		}
		if netflow.Domain(ctx) != "" || ProtocolOf(ctx) != Unknown {
			t.Errorf("domain %q, protocol %q; want none, %q", netflow.Domain(ctx), ProtocolOf(ctx), Unknown)
		}
		got <- read
	})}
	start := time.Now()
	h.ServeFlow(t.Context(), flowtest.NewFlow("udp", testQUICTarget, testClient, session))
	if elapsed := time.Since(start); elapsed > testWait/2 {
		t.Errorf("served after %v, want at once", elapsed)
	}
	read := <-got
	want := []string{"dns query " + testQUICTarget.String(), "to another " + other.String()}
	if len(read) != 2 || read[0] != want[0] || read[1] != want[1] {
		t.Errorf("read %q, want %q", read, want)
	}
}
