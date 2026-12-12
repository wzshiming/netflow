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
		Up:   netem.Profile{Latency: 25 * time.Millisecond},
		Down: netem.Profile{Latency: 25 * time.Millisecond},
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
