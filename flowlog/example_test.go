package flowlog_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/flowlog"
	"github.com/wzshiming/netflow/flowtest"
	"github.com/wzshiming/netflow/handler/tcp"
	"github.com/wzshiming/netflow/sniff"
)

func ExampleHandler() {
	logger := log.New(os.Stdout, "", 0)

	mux := netflow.NewServeMux()
	mux.Handle("udp", ":443", netflow.RejectHandler())
	h := flowlog.Handler(mux, logger)

	f := flowtest.NewFlow("udp", netip.MustParseAddrPort("93.184.216.34:443"), netip.MustParseAddrPort("192.168.1.2:40000"), nil)
	h.ServeFlow(context.Background(), f)

	// Output:
	// 192.168.1.2:40000 -> udp 93.184.216.34:443
	// 192.168.1.2:40000 -> udp 93.184.216.34:443 rejected
}

// Served by a handler of package sniff, as a capture serves its flows, the
// Handler logs a flow with the domain found in its first bytes.
func ExampleHandler_sniff() {
	logger := log.New(os.Stdout, "", 0)

	mux := netflow.NewServeMux()
	mux.Handle("tcp", ":80", netflow.RejectHandler())
	h := &sniff.Handler{Handler: flowlog.Handler(mux, logger)}

	// A flow as a capture would hand it over, its conn one end of a pipe.
	conn, client := net.Pipe()
	defer client.Close()
	go io.WriteString(client, "GET / HTTP/1.1\r\nHost: www.example.com\r\n\r\n")
	f := flowtest.NewFlow("tcp", netip.MustParseAddrPort("93.184.216.34:80"), netip.MustParseAddrPort("192.168.1.2:40000"), conn)
	h.ServeFlow(context.Background(), f)

	// Output:
	// 192.168.1.2:40000 -> tcp 93.184.216.34:80 (www.example.com)
	// 192.168.1.2:40000 -> tcp 93.184.216.34:80 (www.example.com) rejected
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

	f := flowtest.NewFlow("tcp", netip.MustParseAddrPort("93.184.216.34:443"), netip.MustParseAddrPort("192.168.1.2:40000"), nil)
	mux.ServeFlow(context.Background(), f)
	fmt.Println("rejected:", f.Rejected())

	// Output:
	// 192.168.1.2:40000 -> tcp 93.184.216.34:443: network is unreachable
	// rejected: true
}
