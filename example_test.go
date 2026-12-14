package netflow_test

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/flowtest"
)

func ExampleServeMux() {
	named := func(name string) netflow.Handler {
		return netflow.HandlerFunc(func(_ context.Context, f netflow.Flow) {
			fmt.Printf("%s %v: %s\n", f.Network(), f.Target(), name)
		})
	}

	mux := netflow.NewServeMux()
	mux.Handle("tcp", "", named("any tcp"))
	mux.Handle("tcp", ":443", named("port 443"))
	mux.Handle("tcp", "10.0.0.0/8", named("10.0.0.0/8"))
	mux.Handle("tcp", "10.0.0.1:22", named("10.0.0.1 port 22"))
	mux.Handle("udp", ":53", named("dns"))

	client := netip.MustParseAddrPort("192.168.1.2:40000")
	for _, flow := range []struct{ network, target string }{
		{"tcp", "93.184.216.34:80"},
		{"tcp", "93.184.216.34:443"},
		{"tcp", "10.1.2.3:443"},
		{"tcp", "10.0.0.1:22"},
		{"udp", "8.8.8.8:53"},
	} {
		f := flowtest.NewFlow(flow.network, netip.MustParseAddrPort(flow.target), client, nil)
		mux.ServeFlow(context.Background(), f)
	}

	// No pattern matches a udp flow to another port, so it is rejected.
	f := flowtest.NewFlow("udp", netip.MustParseAddrPort("8.8.8.8:123"), client, nil)
	mux.ServeFlow(context.Background(), f)
	fmt.Println("udp 8.8.8.8:123 rejected:", f.Rejected())

	// Output:
	// tcp 93.184.216.34:80: any tcp
	// tcp 93.184.216.34:443: port 443
	// tcp 10.1.2.3:443: 10.0.0.0/8
	// tcp 10.0.0.1:22: 10.0.0.1 port 22
	// udp 8.8.8.8:53: dns
	// udp 8.8.8.8:123 rejected: true
}

func ExampleServeMux_HandleFunc() {
	mux := netflow.NewServeMux()
	mux.HandleFunc("tcp", ":7", func(_ context.Context, f netflow.Flow) {
		conn, err := netflow.Accept(f)
		if err != nil {
			return
		}
		defer conn.Close()
		line, _ := bufio.NewReader(conn).ReadString('\n')
		fmt.Fprint(conn, line)
	})

	// A flow as a capture would hand it over, its conn one end of a pipe.
	conn, client := net.Pipe()
	f := flowtest.NewFlow("tcp", netip.MustParseAddrPort("10.0.0.1:7"), netip.MustParseAddrPort("192.168.1.2:40000"), conn)
	go mux.ServeFlow(context.Background(), f)

	fmt.Fprintln(client, "hello")
	line, _ := bufio.NewReader(client).ReadString('\n')
	fmt.Print(line)

	// Output:
	// hello
}

// A Listener turns the flows of its patterns into the conns of a
// net.Listener, here for an HTTP server that answers for every address the
// clients dial at port 80.
func ExampleListener() {
	l := netflow.NewListener()
	defer l.Close()
	mux := netflow.NewServeMux()
	mux.Handle("tcp", ":80", l)

	go http.Serve(l, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The LocalAddr of the conn is the target the client dialled.
		addr := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
		fmt.Fprintf(w, "you reached %v\n", addr)
	}))

	// A flow as a capture would hand it over, its conn one end of a pipe
	// that claims the addresses of the flow.
	client, target := netip.MustParseAddrPort("192.168.1.2:40000"), netip.MustParseAddrPort("93.184.216.34:80")
	local, remote := net.Pipe()
	f := flowtest.NewFlow("tcp", target, client, addressed{local, client, target})
	go mux.ServeFlow(context.Background(), f)

	fmt.Fprint(remote, "GET / HTTP/1.0\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(remote), nil)
	if err != nil {
		fmt.Println(err)
		return
	}
	body, _ := bufio.NewReader(resp.Body).ReadString('\n')
	fmt.Print(resp.Status, ": ", body)

	// Output:
	// 200 OK: you reached 93.184.216.34:80
}

// addressed is a conn with the addresses of its flow, as the conn a capture
// gives has.
type addressed struct {
	net.Conn
	client, target netip.AddrPort
}

func (c addressed) LocalAddr() net.Addr  { return net.TCPAddrFromAddrPort(c.target) }
func (c addressed) RemoteAddr() net.Addr { return net.TCPAddrFromAddrPort(c.client) }

// A RejectHandler on a narrower pattern refuses flows a wider one would
// serve: without QUIC, a client falls back to TCP.
func ExampleRejectHandler() {
	mux := netflow.NewServeMux()
	mux.HandleFunc("udp", "", func(_ context.Context, f netflow.Flow) {
		fmt.Println("served udp", f.Target())
	})
	mux.Handle("udp", ":443", netflow.RejectHandler())

	client := netip.MustParseAddrPort("192.168.1.2:40000")
	for _, target := range []string{"8.8.8.8:53", "93.184.216.34:443"} {
		f := flowtest.NewFlow("udp", netip.MustParseAddrPort(target), client, nil)
		mux.ServeFlow(context.Background(), f)
		if f.Rejected() {
			fmt.Println("rejected udp", f.Target())
		}
	}

	// Output:
	// served udp 8.8.8.8:53
	// rejected udp 93.184.216.34:443
}

// A handler passes the client of its flow on to what dials for it.
func ExampleWithClientAddr() {
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		fmt.Printf("dialling %s %s for %v\n", network, address, netflow.ClientAddr(ctx))
		return nil, net.ErrClosed
	}

	h := netflow.HandlerFunc(func(ctx context.Context, f netflow.Flow) {
		ctx = netflow.WithClientAddr(ctx, net.TCPAddrFromAddrPort(f.Client()))
		if _, err := dial(ctx, "tcp", f.Target().String()); err != nil {
			f.Reject()
		}
	})
	h.ServeFlow(context.Background(), flowtest.NewFlow("tcp", netip.MustParseAddrPort("93.184.216.34:443"), netip.MustParseAddrPort("192.168.1.2:40000"), nil))

	// Output:
	// dialling tcp 93.184.216.34:443 for 192.168.1.2:40000
}

// A DomainMux dispatches flows by the domain their ctx carries, which a
// handler of package sniff finds in their first bytes.
func ExampleDomainMux() {
	named := func(name string) netflow.Handler {
		return netflow.HandlerFunc(func(ctx context.Context, f netflow.Flow) {
			fmt.Printf("%q: %s\n", netflow.Domain(ctx), name)
		})
	}

	// example.com and the domains under it are two patterns, of one handler.
	site := named("example.com")
	domains := netflow.NewDomainMux()
	domains.Handle("example.com", site)
	domains.Handle("*.example.com", site)
	domains.Handle("*.api.example.com", named("api"))
	domains.Handle("", named("any"))

	client, target := netip.MustParseAddrPort("192.168.1.2:40000"), netip.MustParseAddrPort("93.184.216.34:443")
	for _, domain := range []string{"example.com", "www.example.com", "v1.api.example.com", "example.org", ""} {
		ctx := netflow.WithDomain(context.Background(), domain)
		domains.ServeFlow(ctx, flowtest.NewFlow("tcp", target, client, nil))
	}

	// Output:
	// "example.com": example.com
	// "www.example.com": example.com
	// "v1.api.example.com": api
	// "example.org": any
	// "": any
}

// A RejectICMPHandler of a port unreachable error tells a client at once that
// QUIC is not there, so that it falls back to TCP without waiting.
func ExampleRejectICMPHandler() {
	mux := netflow.NewServeMux()
	mux.Handle("udp", ":443", netflow.RejectICMPHandler(netflow.Unreachable(netflow.PortUnreachable)))

	f := flowtest.NewFlow("udp", netip.MustParseAddrPort("93.184.216.34:443"), netip.MustParseAddrPort("192.168.1.2:40000"), nil)
	mux.ServeFlow(context.Background(), f)
	if e, ok := f.ICMPError(); ok {
		fmt.Println(e, f.Target())
	}

	// Output:
	// unreachable (port) 93.184.216.34:443
}

// A dialer that goes through a proxy tells a relay what refused a target by
// returning an ICMPError, for RefuseFor to tell the client the same.
func ExampleRefuseFor() {
	dial := func(target netip.AddrPort) error {
		// The proxy answered that the host of the target cannot be reached.
		return fmt.Errorf("proxy: dial %v: %w", target, netflow.Unreachable(netflow.HostUnreachable))
	}
	f := flowtest.NewFlow("tcp", netip.MustParseAddrPort("93.184.216.34:443"), netip.MustParseAddrPort("192.168.1.2:40000"), nil)
	if err := dial(f.Target()); err != nil {
		netflow.RefuseFor(f, err)
	}
	e, _ := f.ICMPError()
	fmt.Println(e)

	// Output:
	// unreachable (host)
}
