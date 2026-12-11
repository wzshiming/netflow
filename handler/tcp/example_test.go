package tcp_test

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/flowtest"
	"github.com/wzshiming/netflow/handler/tcp"
)

// The zero Handler relays each TCP flow to the target its client dialled,
// which it dials itself.
func Example() {
	// The target: a server on the loopback that echoes what it reads.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		fmt.Println(err)
		return
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		io.Copy(conn, conn)
	}()

	mux := netflow.NewServeMux()
	mux.Handle("tcp", "", &tcp.Handler{})

	// A flow to the target, as a capture would hand it over.
	conn, client := net.Pipe()
	target := netip.MustParseAddrPort(ln.Addr().String())
	f := flowtest.NewFlow("tcp", netip.MustParseAddrPort("192.168.1.2:40000"), target, conn)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go mux.ServeFlow(ctx, f)

	fmt.Fprintln(client, "hello")
	line, _ := bufio.NewReader(client).ReadString('\n')
	fmt.Print(line)

	// Output:
	// hello
}

// A Handler dials through its DialContext, here that of a net.Dialer with a
// timeout; the method of a proxy's dialer relays the flows through the proxy.
func ExampleHandler_dialContext() {
	d := &net.Dialer{Timeout: 10e9}

	mux := netflow.NewServeMux()
	mux.Handle("tcp", "", &tcp.Handler{DialContext: d.DialContext})
}
