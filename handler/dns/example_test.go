package dns_test

import (
	"context"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/net/dns/dnsmessage"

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

// FilterAAAA keeps IPv6 addresses back from the clients while the path out,
// such as a proxy, has no IPv6, so that they connect over IPv4.
func ExampleFilterAAAA() {
	var ipv6 atomic.Bool // set while IPv6 can be reached
	h := &dns.Handler{
		Middleware: []dns.Middleware{
			dns.FilterAAAA(func(context.Context, *dns.Query) bool { return !ipv6.Load() }),
		},
	}

	mux := netflow.NewServeMux()
	mux.Handle("udp", ":53", h)
	mux.Handle("tcp", ":53", h)
}

// A Middleware customises how a Handler answers: this one answers the names
// of a blocklist with NXDOMAIN itself and asks the servers of a private zone
// for its names, any other query passing on as it came.
func ExampleMiddleware() {
	blocked := map[string]bool{"ads.example.": true}
	route := func(next dns.Resolver) dns.Resolver {
		return dns.ResolverFunc(func(ctx context.Context, q *dns.Query) ([]byte, error) {
			question, ok := q.Question()
			if !ok {
				return next.Resolve(ctx, q)
			}
			name := strings.ToLower(question.Name.String())
			switch {
			case blocked[name]:
				return q.Reply(dnsmessage.RCodeNameError)
			case strings.HasSuffix(name, ".corp."):
				q.Upstreams = []string{"10.0.0.53:53"}
			}
			return next.Resolve(ctx, q)
		})
	}
	h := &dns.Handler{
		Upstreams:  []string{"1.1.1.1:53"},
		Middleware: []dns.Middleware{route},
	}

	mux := netflow.NewServeMux()
	mux.Handle("udp", ":53", h)
	mux.Handle("tcp", ":53", h)
}
