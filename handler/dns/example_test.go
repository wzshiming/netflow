package dns_test

import (
	"time"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/handler/dns"
)

// A Handler answers the DNS queries of both networks: those of each server
// its clients address with what that server answers.
func Example() {
	h := &dns.Handler{}

	mux := netflow.NewServeMux()
	mux.Handle("udp", ":53", h)
	mux.Handle("tcp", ":53", h)
}

// With Upstreams, a Handler answers every query with what those servers
// answer, whichever server the client addressed.
func ExampleHandler_upstreams() {
	h := &dns.Handler{
		Upstreams:   []string{"1.1.1.1:53", "8.8.8.8:53"},
		FailTimeout: time.Minute,
		MaxStale:    time.Hour,
	}

	mux := netflow.NewServeMux()
	mux.Handle("udp", ":53", h)
	mux.Handle("tcp", ":53", h)
}
