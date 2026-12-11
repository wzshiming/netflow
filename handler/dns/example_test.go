package dns_test

import (
	"log"
	"time"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/handler/dns"
)

// A Server serves the conns of a netflow.Listener that takes the flows of
// both networks to the DNS port.
func Example() {
	l := netflow.NewListener()
	defer l.Close()

	mux := netflow.NewServeMux()
	mux.Handle("udp", ":53", l)
	mux.Handle("tcp", ":53", l)

	srv := &dns.Server{}
	go func() {
		log.Print(srv.Serve(l))
	}()
}

// With Upstreams, a Server answers every query with what those servers
// answer, whichever server the client addressed.
func ExampleServer_upstreams() {
	l := netflow.NewListener()
	defer l.Close()

	srv := &dns.Server{
		Upstreams:   []string{"1.1.1.1:53", "8.8.8.8:53"},
		FailTimeout: time.Minute,
		MaxStale:    time.Hour,
	}
	go func() {
		log.Print(srv.Serve(l))
	}()
}
