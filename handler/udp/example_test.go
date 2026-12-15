package udp_test

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/flowtest"
	"github.com/wzshiming/netflow/handler/udp"
)

// The zero Handler relays the datagrams of a UDP session to the targets its
// client sends them to, over a conn it dials per target.
func Example() {
	// The target: a socket on the loopback that echoes each datagram.
	echo, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		fmt.Println(err)
		return
	}
	defer echo.Close()
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := echo.ReadFrom(buf)
			if err != nil {
				return
			}
			echo.WriteTo(buf[:n], from)
		}
	}()

	mux := netflow.NewServeMux()
	mux.Handle("udp", "", &udp.Handler{})

	// A session whose first datagram goes to the target, as a capture
	// would hand it over.
	client := netip.MustParseAddrPort("192.168.1.2:40000")
	target := echo.LocalAddr().(*net.UDPAddr).AddrPort()
	session := flowtest.NewSession(client, target)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go mux.ServeFlow(ctx, flowtest.NewFlow("udp", target, client, session))

	session.Send([]byte("hello"), target)
	reply, from, ok := session.NextReply(10 * time.Second)
	fmt.Println(string(reply), from == target, ok)

	// Output:
	// hello true true
}

// With ListenPacket set, a Handler relays each session full cone, through one
// socket of its own.
func ExampleHandler_listenPacket() {
	var lc net.ListenConfig

	mux := netflow.NewServeMux()
	mux.Handle("udp", "", &udp.Handler{
		ListenPacket: lc.ListenPacket,
		IdleTimeout:  2 * time.Minute,
	})
}

// Proxied relays a UDP session through the conns of a dialer, as one through a
// proxy: here a net.Dialer, whose connected conns reach one target each.
func ExampleProxied() {
	echo, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		fmt.Println(err)
		return
	}
	defer echo.Close()
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := echo.ReadFrom(buf)
			if err != nil {
				return
			}
			echo.WriteTo(buf[:n], from)
		}
	}()

	var dialer net.Dialer
	mux := netflow.NewServeMux()
	mux.Handle("udp", "", &udp.Handler{ListenPacket: udp.Proxied(&dialer, udp.ProxiedOptions{})})

	client := netip.MustParseAddrPort("192.168.1.2:40000")
	target := echo.LocalAddr().(*net.UDPAddr).AddrPort()
	session := flowtest.NewSession(client, target)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go mux.ServeFlow(ctx, flowtest.NewFlow("udp", target, client, session))

	session.Send([]byte("hello"), target)
	reply, from, ok := session.NextReply(10 * time.Second)
	fmt.Println(string(reply), from == target, ok)

	// Output:
	// hello true true
}
