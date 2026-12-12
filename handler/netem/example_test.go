package netem_test

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"time"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/flowtest"
	"github.com/wzshiming/netflow/handler/netem"
	"github.com/wzshiming/netflow/handler/tcp"
	"github.com/wzshiming/netflow/handler/udp"
)

func ExampleHandler() {
	echo := netflow.HandlerFunc(func(_ context.Context, f netflow.Flow) {
		conn, err := f.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, 4)
		if _, err := io.ReadFull(conn, buf); err == nil {
			conn.Write(buf)
		}
	})

	// A link of 25ms each way, as far as from one coast of a continent to
	// the other.
	h := &netem.Handler{
		Next: echo,
		Link: netem.Link{
			Up:   netem.Profile{Latency: 25 * time.Millisecond},
			Down: netem.Profile{Latency: 25 * time.Millisecond},
		},
	}

	client, server := net.Pipe()
	defer client.Close()
	f := flowtest.NewFlow("tcp", netip.MustParseAddrPort("10.0.0.1:7"), netip.MustParseAddrPort("192.168.1.2:40000"), server)
	go h.ServeFlow(context.Background(), f)

	start := time.Now()
	client.Write([]byte("ping"))
	reply := make([]byte, 4)
	io.ReadFull(client, reply)
	// The handshake takes a round trip, the ping and its echo another.
	fmt.Println(string(reply), time.Since(start) >= 100*time.Millisecond)
	// Output: ping true
}

func ExampleLink_DialContext() {
	// Clients on a mobile network, their relay on to the targets across a
	// satellite.
	mux := netflow.NewServeMux()
	mux.Handle("tcp", "", &netem.Handler{
		Next: &tcp.Handler{DialContext: netem.Satellite.DialContext(nil)},
		Link: netem.LTE,
	})
	mux.Handle("udp", "", &netem.Handler{
		Next: &udp.Handler{ListenPacket: netem.Satellite.ListenPacket(nil)},
		Link: netem.LTE,
	})
}
