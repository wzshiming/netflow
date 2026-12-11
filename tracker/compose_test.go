package tracker_test

import (
	"bytes"
	"errors"
	"log"
	"net"
	"strings"
	"testing"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/flowlog"
	"github.com/wzshiming/netflow/tracker"
)

// A tracker and flowlog wrap the same dial, each doing its part, and the conn
// still tells a relay the socket it wraps.
func TestTrackerAndFlowlogCompose(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	var logs bytes.Buffer
	var conns tracker.Tracker
	var d net.Dialer
	dial := conns.DialContext(flowlog.DialContext(d.DialContext, log.New(&logs, "", 0)))

	ctx := netflow.WithClientAddr(t.Context(), &net.TCPAddr{IP: net.IPv4(192, 168, 1, 2), Port: 40000})
	conn, err := dial(ctx, "tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	rc, ok := conn.(interface{ RelayConn() net.Conn })
	if !ok {
		t.Fatal("the conn has no RelayConn")
	}
	if _, ok := rc.RelayConn().(*net.TCPConn); !ok {
		t.Errorf("RelayConn = %T, want *net.TCPConn", rc.RelayConn())
	}

	if _, err := dial(ctx, "tcp4", "127.0.0.1:1"); err == nil {
		t.Fatal("dial to a closed port succeeded")
	}
	if got := logs.String(); !strings.HasPrefix(got, "192.168.1.2:40000 -> tcp4 127.0.0.1:1: ") {
		t.Errorf("log = %q, want the failed dial with its client", got)
	}

	if n, err := conns.CloseNetwork("ip4"); n != 1 || err != nil {
		t.Errorf("CloseNetwork(ip4) = %d, %v; want 1, nil", n, err)
	}
	if _, err := conn.Write([]byte("x")); !errors.Is(err, net.ErrClosed) {
		t.Errorf("write after CloseNetwork = %v, want net.ErrClosed", err)
	}
}

var (
	_ netflow.DialFunc         = (&net.Dialer{}).DialContext
	_ netflow.ListenPacketFunc = (&net.ListenConfig{}).ListenPacket
)
