package flowlog_test

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/flowlog"
	"github.com/wzshiming/netflow/flowtest"
	"github.com/wzshiming/netflow/handler/tcp"
)

func ExampleHandler() {
	logger := log.New(os.Stdout, "", 0)

	mux := netflow.NewServeMux()
	mux.Handle("udp", ":443", netflow.RejectHandler())
	h := flowlog.Handler(mux, logger)

	f := flowtest.NewFlow("udp", netip.MustParseAddrPort("192.168.1.2:40000"), netip.MustParseAddrPort("93.184.216.34:443"), nil)
	h.ServeFlow(context.Background(), f)

	// Output:
	// 192.168.1.2:40000 -> udp 93.184.216.34:443
	// 192.168.1.2:40000 -> udp 93.184.216.34:443 rejected
}

// The function DialContext returns logs each dial that fails, with the client
// it was for.
func ExampleDialContext() {
	unreachable := func(ctx context.Context, network, address string) (net.Conn, error) {
		return nil, errors.New("network is unreachable")
	}
	logger := log.New(os.Stdout, "", 0)

	mux := netflow.NewServeMux()
	mux.Handle("tcp", "", &tcp.Handler{
		DialContext: flowlog.DialContext(unreachable, logger),
	})

	f := flowtest.NewFlow("tcp", netip.MustParseAddrPort("192.168.1.2:40000"), netip.MustParseAddrPort("93.184.216.34:443"), nil)
	mux.ServeFlow(context.Background(), f)
	fmt.Println("rejected:", f.Rejected())

	// Output:
	// 192.168.1.2:40000 -> tcp 93.184.216.34:443: network is unreachable
	// rejected: true
}
