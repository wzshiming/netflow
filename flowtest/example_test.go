package flowtest_test

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/flowtest"
)

// A handler under test is served a Flow, and what it did to the flow is asked
// of the Flow after.
func ExampleFlow() {
	// The handler under test rejects every flow to port 443.
	h := netflow.HandlerFunc(func(_ context.Context, f netflow.Flow) {
		if f.Target().Port() == 443 {
			f.Reject()
		}
	})

	f := flowtest.NewFlow("udp", netip.MustParseAddrPort("192.168.1.2:40000"), netip.MustParseAddrPort("93.184.216.34:443"), nil)
	h.ServeFlow(context.Background(), f)
	fmt.Println(f.Accepted(), f.Rejected())

	// Output:
	// false true
}

// A Session is the conn of a UDP flow: the test sends the datagrams of the
// client and takes those the handler sends back.
func ExampleSession() {
	client, target := netip.MustParseAddrPort("192.168.1.2:40000"), netip.MustParseAddrPort("8.8.8.8:53")
	session := flowtest.NewSession(client, target)
	f := flowtest.NewFlow("udp", client, target, session)

	// The handler under test answers each datagram with itself, from the
	// address it was sent to.
	go func() {
		conn, err := f.Accept()
		if err != nil {
			return
		}
		pc := conn.(net.PacketConn)
		buf := make([]byte, 1500)
		for {
			n, to, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			pc.WriteTo(buf[:n], to)
		}
	}()

	session.Send([]byte("hello"), target)
	reply, from, ok := session.NextReply(10 * time.Second)
	fmt.Println(string(reply), from, ok)
	session.Close()

	// Output:
	// hello 8.8.8.8:53 true
}
