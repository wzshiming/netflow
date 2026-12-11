package icmp_test

import (
	"context"
	"fmt"
	"net"
	"net/netip"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/flowtest"
	"github.com/wzshiming/netflow/handler/icmp"
)

// A Handler relays the pings of the clients to their targets, and an Echo
// answers those to one address itself.
func Example() {
	mux := netflow.NewServeMux()
	mux.Handle("icmp", "", &icmp.Handler{})
	mux.Handle("icmp", "198.18.0.1", icmp.Echo{})
}

func ExampleEcho() {
	mux := netflow.NewServeMux()
	mux.Handle("icmp", "198.18.0.1", icmp.Echo{})

	// An echo session, as a capture would hand it over: its conn carries
	// the ICMP messages from their type byte on.
	conn, client := net.Pipe()
	f := flowtest.NewFlow("icmp", netip.MustParseAddrPort("192.168.1.2:7"), netip.MustParseAddrPort("198.18.0.1:0"), conn)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go mux.ServeFlow(ctx, f)

	// An echo request: type 8, code 0, checksum, identifier 7, sequence
	// number 1 and its payload.
	request := append([]byte{8, 0, 0, 0, 0, 7, 0, 1}, "ping"...)
	go client.Write(request)

	reply := make([]byte, len(request))
	n, _ := client.Read(reply)
	fmt.Printf("type %d, sequence number %d, payload %q\n", reply[0], reply[7], reply[8:n])

	// Output:
	// type 0, sequence number 1, payload "ping"
}
