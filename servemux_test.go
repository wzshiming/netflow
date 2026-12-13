package netflow

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
)

// testFlow is a Flow without a connection, recording whether it was rejected.
type testFlow struct {
	network  string
	target   netip.AddrPort
	rejected bool
}

func (f *testFlow) Network() string             { return f.network }
func (f *testFlow) Target() netip.AddrPort      { return f.target }
func (f *testFlow) Client() netip.AddrPort      { return netip.MustParseAddrPort("10.0.0.2:40000") }
func (f *testFlow) Accept() (net.Conn, error)   { return nil, errors.New("testFlow has no conn") }
func (f *testFlow) Reject()                     { f.rejected = true }
func (f *testFlow) Drop()                       { f.rejected = true }
func (f *testFlow) Unreachable(UnreachableCode) { f.rejected = true }

func testFlowTo(network, target string) *testFlow {
	return &testFlow{network: network, target: netip.MustParseAddrPort(target)}
}

// testNamed returns a handler appending name to *served.
func testNamed(name string, served *[]string) Handler {
	return HandlerFunc(func(context.Context, Flow) { *served = append(*served, name) })
}

func TestServeMuxRoutesExactPortBeforeAnyPort(t *testing.T) {
	for _, network := range []string{"tcp", "udp"} {
		t.Run(network, func(t *testing.T) {
			var served []string
			m := NewServeMux()
			m.Handle(network, "", testNamed("fallback", &served))
			m.Handle(network, ":443", testNamed("443", &served))
			f := testFlowTo(network, "10.0.0.9:443")
			m.ServeFlow(t.Context(), f)
			if len(served) != 1 || served[0] != "443" || f.rejected {
				t.Fatalf("%s flow to port 443 served by %q, rejected %v; want only the port-443 handler", network, served, f.rejected)
			}
		})
	}
}

func TestServeMuxRoutesOtherPortsToAnyPattern(t *testing.T) {
	for _, network := range []string{"tcp", "udp"} {
		t.Run(network, func(t *testing.T) {
			var served []string
			m := NewServeMux()
			m.Handle(network, "", testNamed("fallback", &served))
			m.Handle(network, ":443", testNamed("443", &served))
			f := testFlowTo(network, "10.0.0.9:80")
			m.ServeFlow(t.Context(), f)
			if len(served) != 1 || served[0] != "fallback" || f.rejected {
				t.Fatalf("%s flow to port 80 served by %q, rejected %v; want only the %s fallback", network, served, f.rejected, network)
			}
		})
	}
}

func TestServeMuxRejectsFlowWithoutHandler(t *testing.T) {
	for _, tc := range []struct{ network, other string }{{"tcp", "udp"}, {"udp", "tcp"}} {
		t.Run(tc.network, func(t *testing.T) {
			var served []string
			m := NewServeMux()
			m.Handle(tc.network, ":53", testNamed("53", &served))
			m.Handle(tc.other, "", testNamed(tc.other+" fallback", &served))
			m.Handle(tc.other, ":1234", testNamed(tc.other+" 1234", &served))
			f := testFlowTo(tc.network, "10.0.0.9:1234")
			m.ServeFlow(t.Context(), f)
			if !f.rejected || len(served) != 0 {
				t.Fatalf("%s flow to port 1234 with no %s handler: rejected %v, served by %q; want rejected and no handler invoked", tc.network, tc.network, f.rejected, served)
			}
		})
	}
}

func TestServeMuxHandlePanics(t *testing.T) {
	noop := HandlerFunc(func(context.Context, Flow) {})
	for _, tc := range []struct {
		name string
		do   func(m *ServeMux)
	}{
		{"unknown network", func(m *ServeMux) { m.Handle("ip", "", noop) }},
		{"nil handler", func(m *ServeMux) { m.Handle("tcp", ":80", nil) }},
		{"icmp port", func(m *ServeMux) { m.Handle("icmp", ":7", noop) }},
		{"icmp host and port", func(m *ServeMux) { m.Handle("icmp", "10.0.0.9:7", noop) }},
		{"duplicate icmp any as :0", func(m *ServeMux) { m.Handle("icmp", "", noop); m.Handle("icmp", ":0", noop) }},
		{"duplicate", func(m *ServeMux) { m.Handle("udp", ":53", noop); m.Handle("udp", ":53", noop) }},
		{"duplicate any", func(m *ServeMux) { m.Handle("tcp", "", noop); m.Handle("tcp", "", noop) }},
		{"duplicate any as :0", func(m *ServeMux) { m.Handle("tcp", "", noop); m.Handle("tcp", ":0", noop) }},
		{"duplicate masked prefix", func(m *ServeMux) { m.Handle("udp", "10.0.0.1/8", noop); m.Handle("udp", "10.0.0.0/8", noop) }},
		{"duplicate prefix and port", func(m *ServeMux) { m.Handle("udp", "[fd00::/8]:53", noop); m.Handle("udp", "[fd00::/8]:53", noop) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Fatalf("Handle did not panic on a registration with %s", tc.name)
				}
			}()
			tc.do(NewServeMux())
		})
	}
}

func TestServeMuxHandlePanicsOnInvalidPattern(t *testing.T) {
	noop := HandlerFunc(func(context.Context, Flow) {})
	for _, pattern := range []string{"example.com:53", "example.com", "10.0.0.0/8:", ":", ":65536", ":abc", ":-1", "fd00::/8:53", "10.0.0.0/33", "1.2.3", "[10.0.0.0/8"} {
		t.Run(pattern, func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Fatalf("Handle(%q) did not panic on an unparsable pattern", pattern)
				}
			}()
			NewServeMux().Handle("tcp", pattern, noop)
		})
	}
}

func TestServeMuxHandleParsesPattern(t *testing.T) {
	for _, tc := range []struct {
		pattern string
		prefix  string // "" for any address
		port    uint16
	}{
		{"", "", 0},
		{":53", "", 53},
		{":0", "", 0},
		{"1.1.1.1", "1.1.1.1/32", 0},
		{"1.1.1.1:443", "1.1.1.1/32", 443},
		{"10.0.0.0/8", "10.0.0.0/8", 0},
		{"10.0.0.0/8:53", "10.0.0.0/8", 53},
		{"10.0.0.1/8", "10.0.0.0/8", 0},
		{"[fd00::/8]:53", "fd00::/8", 53},
		{"[fd00::/8]", "fd00::/8", 0},
		{"fd00::/8", "fd00::/8", 0},
		{"[2001:db8::1]:443", "2001:db8::1/128", 443},
		{"2001:db8::1", "2001:db8::1/128", 0},
		{"::ffff:10.0.0.1", "10.0.0.1/32", 0},
		{":65535", "", 65535},
	} {
		t.Run(tc.pattern, func(t *testing.T) {
			m := NewServeMux()
			h := HandlerFunc(func(context.Context, Flow) {})
			m.Handle("udp", tc.pattern, h)
			want := muxRoute{network: "udp", port: tc.port}
			if tc.prefix != "" {
				want.prefix = netip.MustParsePrefix(tc.prefix)
			}
			if _, ok := m.handlers[want]; !ok || len(m.handlers) != 1 {
				t.Fatalf("Handle(%q) registered %v, want only %+v", tc.pattern, m.handlers, want)
			}
		})
	}
}

func TestServeMuxHandleStoresIPv4MappedPrefixAsIPv4(t *testing.T) {
	for _, tc := range []struct {
		pattern string
		prefix  string
		port    uint16
	}{
		{"::ffff:10.0.0.0/104", "10.0.0.0/8", 0},
		{"::ffff:10.0.0.1/128", "10.0.0.1/32", 0},
		{"[::ffff:10.0.0.0/104]:53", "10.0.0.0/8", 53},
	} {
		t.Run(tc.pattern, func(t *testing.T) {
			m := NewServeMux()
			m.Handle("udp", tc.pattern, HandlerFunc(func(context.Context, Flow) {}))
			want := muxRoute{network: "udp", prefix: netip.MustParsePrefix(tc.prefix), port: tc.port}
			if _, ok := m.handlers[want]; !ok || len(m.handlers) != 1 {
				t.Fatalf("Handle(%q) registered %v, want only %+v", tc.pattern, m.handlers, want)
			}
		})
	}
}

func TestServeMuxRoutesIPv4TargetToIPv4MappedPrefix(t *testing.T) {
	var served []string
	m := NewServeMux()
	m.Handle("tcp", "::ffff:10.0.0.0/104", testNamed("mapped", &served))
	f := testFlowTo("tcp", "10.1.2.3:80")
	m.ServeFlow(t.Context(), f)
	if len(served) != 1 || served[0] != "mapped" || f.rejected {
		t.Fatalf("flow to 10.1.2.3:80 served by %q, rejected %v; want the ::ffff:10.0.0.0/104 handler", served, f.rejected)
	}
}

func TestServeMuxHandlePanicsOnIPv4MappedTwinOfIPv4Prefix(t *testing.T) {
	noop := HandlerFunc(func(context.Context, Flow) {})
	m := NewServeMux()
	m.Handle("udp", "10.0.0.0/8", noop)
	defer func() {
		if recover() == nil {
			t.Fatal("Handle(\"::ffff:10.0.0.0/104\") after \"10.0.0.0/8\" did not panic as a duplicate")
		}
	}()
	m.Handle("udp", "::ffff:10.0.0.0/104", noop)
}

// testHandlePanic returns the message Handle(network, pattern) panics with, failing t if it does not.
func testHandlePanic(t *testing.T, pattern string) (msg string) {
	t.Helper()
	defer func() {
		r := recover()
		if r == nil {
			t.Fatalf("Handle(%q) did not panic", pattern)
		}
		msg = fmt.Sprint(r)
	}()
	NewServeMux().Handle("tcp", pattern, HandlerFunc(func(context.Context, Flow) {}))
	return ""
}

func TestServeMuxHandlePanicsOnIPv4MappedPrefixShorterThan96(t *testing.T) {
	if msg := testHandlePanic(t, "::ffff:0.0.0.0/90"); !strings.Contains(msg, "IPv4-mapped") {
		t.Fatalf("Handle(\"::ffff:0.0.0.0/90\") panicked with %q, want it to name the IPv4-mapped prefix", msg)
	}
}

func TestServeMuxHandleInvalidHostPanicReportsHostError(t *testing.T) {
	for _, tc := range []struct{ pattern, want string }{
		{"10.0.0.0/33", "prefix length out of range"},
		{"1.2.3", "IPv4 address too short"},
		{"10.0.0.0/08", "bad bits after slash"},
	} {
		t.Run(tc.pattern, func(t *testing.T) {
			msg := testHandlePanic(t, tc.pattern)
			if !strings.Contains(msg, tc.want) || strings.Contains(msg, "missing port") {
				t.Fatalf("Handle(%q) panicked with %q, want the host error %q, not missing port", tc.pattern, msg, tc.want)
			}
		})
	}
}

func TestServeMuxHandlePanicsOnZonedAddress(t *testing.T) {
	for _, pattern := range []string{"fe80::1%eth0", "[fe80::1%eth0]:53"} {
		t.Run(pattern, func(t *testing.T) {
			if msg := testHandlePanic(t, pattern); !strings.Contains(msg, "zone") {
				t.Fatalf("Handle(%q) panicked with %q, want it to mention the zone", pattern, msg)
			}
		})
	}
}

func TestServeMuxLayersLongestPrefixFirstWithFallThrough(t *testing.T) {
	for _, tc := range []struct {
		name     string
		patterns []string
		target   string
		want     string // a pattern, or "reject"
	}{
		{"prefix and port beat prefix, any address and other hosts", []string{"1.1.1.1:53", "10.0.0.0/8:53", "10.0.0.0/8", ":53", ""}, "10.1.2.3:53", "10.0.0.0/8:53"},
		{"prefix any port beats any address", []string{"1.1.1.1:53", "10.0.0.0/8:53", "10.0.0.0/8", ":53", ""}, "10.1.2.3:80", "10.0.0.0/8"},
		{"longer prefix beats a more specific port", []string{"10.1.2.3", "10.0.0.0/8:53"}, "10.1.2.3:53", "10.1.2.3"},
		{"longer prefix beats shorter prefix", []string{"10.0.0.0/8", "10.1.0.0/16", "0.0.0.0/0"}, "10.1.2.3:80", "10.1.0.0/16"},
		{"a layer without the port falls through to a shorter prefix", []string{"10.1.0.0/16:53", "10.0.0.0/8"}, "10.1.2.3:80", "10.0.0.0/8"},
		{"a layer without the port falls through to any address", []string{"10.0.0.0/8:53", ":80"}, "10.1.2.3:80", ":80"},
		{"nothing matches", []string{"10.0.0.0/8:53"}, "10.1.2.3:80", "reject"},
		{"an IPv6 target skips IPv4 entries", []string{"0.0.0.0/0", "10.0.0.0/8:53"}, "[2001:db8::5]:53", "reject"},
		{"an IPv6 target reaches any address", []string{"0.0.0.0/0", ""}, "[2001:db8::5]:53", ""},
		{"an IPv4 target skips IPv6 entries", []string{"::/0", "[::]:53"}, "10.1.2.3:53", "reject"},
		{"an IPv6 target matches IPv6 entries", []string{"2001:db8::/32", "::/0", "10.0.0.0/8"}, "[2001:db8::5]:53", "2001:db8::/32"},
		{"an IPv4-mapped target matches IPv4 entries", []string{"::/0", "10.0.0.0/8:53"}, "[::ffff:10.1.2.3]:53", "10.0.0.0/8:53"},
	} {
		for _, network := range []string{"tcp", "udp"} {
			t.Run(network+"/"+tc.name, func(t *testing.T) {
				var served []string
				m := NewServeMux()
				for _, p := range tc.patterns {
					m.Handle(network, p, testNamed(p, &served))
				}
				f := testFlowTo(network, tc.target)
				m.ServeFlow(t.Context(), f)
				if tc.want == "reject" {
					if !f.rejected || len(served) != 0 {
						t.Fatalf("%s flow to %s with %q: served by %q, rejected %v; want rejected and no handler", network, tc.target, tc.patterns, served, f.rejected)
					}
					return
				}
				if len(served) != 1 || served[0] != tc.want || f.rejected {
					t.Fatalf("%s flow to %s with %q: served by %q, rejected %v; want only %q", network, tc.target, tc.patterns, served, f.rejected, tc.want)
				}
			})
		}
	}
}

// The pattern "" serves the flows of its network that no other layer does, and those of no other network.
func TestServeMuxAnyPatternServesUnmatchedFlows(t *testing.T) {
	for _, network := range []string{"tcp", "udp"} {
		t.Run(network, func(t *testing.T) {
			var served []string
			var got Flow
			m := NewServeMux()
			m.Handle(network, "10.0.0.0/8:53", testNamed("10.0.0.0/8:53", &served))
			m.HandleFunc(network, "", func(_ context.Context, f Flow) { got = f })
			f := testFlowTo(network, "10.1.2.3:80")
			m.ServeFlow(t.Context(), f)
			if got != f || f.rejected || len(served) != 0 {
				t.Fatalf("%s flow matching no layer: the any pattern got %v, rejected %v, served by %q; want only the any pattern with the flow", network, got, f.rejected, served)
			}
			other := testFlowTo("icmp", "10.1.2.3:0")
			m.ServeFlow(t.Context(), other)
			if !other.rejected || got != f {
				t.Fatalf("icmp flow on a ServeMux with the any pattern of %s alone: rejected %v, want it rejected and not served", network, other.rejected)
			}
		})
	}
}

func TestServeMuxAnyPatternNotCalledForMatchedFlows(t *testing.T) {
	var served []string
	m := NewServeMux()
	m.Handle("tcp", "10.0.0.0/8:53", testNamed("10.0.0.0/8:53", &served))
	m.Handle("tcp", "", testNamed("any", &served))
	m.ServeFlow(t.Context(), testFlowTo("tcp", "10.1.2.3:53"))
	if len(served) != 1 || served[0] != "10.0.0.0/8:53" {
		t.Fatalf("matched flow served by %q, want only 10.0.0.0/8:53", served)
	}
}

// The zero ServeMux rejects every flow and takes handlers as one from NewServeMux does.
func TestServeMuxZeroValue(t *testing.T) {
	var m ServeMux
	f := testFlowTo("tcp", "10.0.0.9:80")
	m.ServeFlow(t.Context(), f)
	if !f.rejected {
		t.Fatal("flow on the zero ServeMux not rejected")
	}
	var served []string
	m.Handle("tcp", "10.0.0.0/8", testNamed("10.0.0.0/8", &served))
	m.Handle("udp", "", testNamed("udp", &served))
	for _, f := range []*testFlow{testFlowTo("tcp", "10.0.0.9:80"), testFlowTo("udp", "192.0.2.1:53")} {
		m.ServeFlow(t.Context(), f)
		if f.rejected {
			t.Fatalf("%s flow to %v rejected by the zero ServeMux with a handler for it", f.network, f.target)
		}
	}
	if !slices.Equal(served, []string{"10.0.0.0/8", "udp"}) {
		t.Fatalf("served by %q, want 10.0.0.0/8 then udp", served)
	}
}

func TestServeMuxHandleFunc(t *testing.T) {
	m := NewServeMux()
	var got Flow
	m.HandleFunc("icmp", "10.0.0.9", func(_ context.Context, f Flow) { got = f })
	f := testFlowTo("icmp", "10.0.0.9:0")
	m.ServeFlow(t.Context(), f)
	if got != f || f.rejected {
		t.Fatalf("HandleFunc's function got %v, rejected %v; want it served the flow", got, f.rejected)
	}
	defer func() {
		if recover() == nil {
			t.Fatal("HandleFunc of a nil function did not panic")
		}
	}()
	m.HandleFunc("tcp", "", nil)
}

func TestServeMuxHandleConcurrentWithServeFlow(t *testing.T) {
	m := NewServeMux()
	m.Handle("tcp", "", HandlerFunc(func(context.Context, Flow) {}))
	var wg sync.WaitGroup
	for i := range 50 {
		wg.Go(func() {
			m.Handle("udp", fmt.Sprintf("10.%d.0.0/16:%d", i, 1000+i), HandlerFunc(func(context.Context, Flow) {}))
		})
		wg.Go(func() { m.ServeFlow(t.Context(), testFlowTo("udp", fmt.Sprintf("10.%d.0.9:%d", i, 1000+i))) })
	}
	wg.Wait()
}

func TestRejectHandlerRejectsEveryFlow(t *testing.T) {
	for _, network := range []string{"tcp", "udp", "icmp"} {
		f := testFlowTo(network, "10.0.0.9:0")
		RejectHandler().ServeFlow(t.Context(), f)
		if !f.rejected {
			t.Errorf("%s flow not rejected", network)
		}
	}
}

// A pattern of RejectHandler refuses its flows though a wider pattern would serve them.
func TestServeMuxRejectHandlerRefusesItsPatternWithinAWiderOne(t *testing.T) {
	var served []string
	m := NewServeMux()
	m.Handle("udp", "", testNamed("udp", &served))
	m.Handle("udp", ":443", RejectHandler())
	refused := testFlowTo("udp", "10.0.0.9:443")
	m.ServeFlow(t.Context(), refused)
	if !refused.rejected || len(served) != 0 {
		t.Fatalf("udp flow to port 443: rejected %v, served by %q; want rejected and no handler invoked", refused.rejected, served)
	}
	other := testFlowTo("udp", "10.0.0.9:53")
	m.ServeFlow(t.Context(), other)
	if other.rejected || len(served) != 1 || served[0] != "udp" {
		t.Fatalf("udp flow to port 53: rejected %v, served by %q; want it served by the any-port handler", other.rejected, served)
	}
}

// benchPrefixes returns n distinct IPv4 prefixes of /16 to /28, none of them holding 203.0.113.9.
func benchPrefixes(n int) []netip.Prefix {
	miss := netip.MustParseAddr("203.0.113.9")
	rng := rand.New(rand.NewPCG(1, 2))
	seen := make(map[netip.Prefix]bool, n)
	prefixes := make([]netip.Prefix, 0, n)
	for len(prefixes) < n {
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], rng.Uint32())
		p := netip.PrefixFrom(netip.AddrFrom4(b), 16+rng.IntN(13)).Masked()
		if seen[p] || p.Contains(miss) {
			continue
		}
		seen[p] = true
		prefixes = append(prefixes, p)
	}
	return prefixes
}

// BenchmarkServeMuxServeFlow dispatches flows on a ServeMux of n prefixes: to targets within them, and to one within none.
func BenchmarkServeMuxServeFlow(b *testing.B) {
	for _, n := range []int{10, 1000, 10000} {
		prefixes := benchPrefixes(n)
		m := NewServeMux()
		for _, p := range prefixes {
			m.Handle("tcp", p.String(), HandlerFunc(func(context.Context, Flow) {}))
		}
		hits := make([]*testFlow, 64)
		for i := range hits {
			hits[i] = &testFlow{network: "tcp", target: netip.AddrPortFrom(prefixes[i*len(prefixes)/len(hits)].Addr(), 443)}
		}
		miss := testFlowTo("tcp", "203.0.113.9:443")
		b.Run(fmt.Sprintf("prefixes=%d/hit", n), func(b *testing.B) {
			for i := range b.N {
				m.ServeFlow(b.Context(), hits[i%len(hits)])
			}
		})
		b.Run(fmt.Sprintf("prefixes=%d/miss", n), func(b *testing.B) {
			for range b.N {
				m.ServeFlow(b.Context(), miss)
			}
		})
	}
}

// BenchmarkServeMuxHandle registers n prefixes on a new ServeMux.
func BenchmarkServeMuxHandle(b *testing.B) {
	for _, n := range []int{10, 1000, 10000} {
		patterns := make([]string, n)
		for i, p := range benchPrefixes(n) {
			patterns[i] = p.String()
		}
		h := HandlerFunc(func(context.Context, Flow) {})
		b.Run(fmt.Sprintf("prefixes=%d", n), func(b *testing.B) {
			for range b.N {
				m := NewServeMux()
				for _, p := range patterns {
					m.Handle("tcp", p, h)
				}
			}
		})
	}
}

// muxOracle tells the handler of a flow as the doc of ServeMux does, from every route registered: the first, of the prefixes that hold the target's address, longest first, and the any-address layer after them, with a handler for the target's port or for any port.
func muxOracle(routes map[muxRoute]int, network string, target netip.AddrPort) (handler int, ok bool) {
	addr := target.Addr().Unmap()
	var layers []netip.Prefix
	for r := range routes {
		if r.network == network && r.prefix.IsValid() && r.prefix.Contains(addr) && !slices.Contains(layers, r.prefix) {
			layers = append(layers, r.prefix)
		}
	}
	slices.SortFunc(layers, func(a, b netip.Prefix) int { return b.Bits() - a.Bits() })
	for _, prefix := range append(layers, netip.Prefix{}) {
		for _, port := range []uint16{target.Port(), 0} {
			if h, ok := routes[muxRoute{network, prefix, port}]; ok {
				return h, true
			}
		}
	}
	return 0, false
}

func TestServeMuxDispatchesAsItsLayersTell(t *testing.T) {
	rng := rand.New(rand.NewPCG(3, 4))
	// The addresses differ in a few bits only, so that the prefixes drawn hold one another and the targets.
	addr := func() netip.Addr {
		if rng.IntN(2) == 0 {
			return netip.AddrFrom4([4]byte{10, byte(rng.IntN(2) << 7), byte(rng.IntN(4) << 6), byte(rng.IntN(4))})
		}
		return netip.AddrFrom16([16]byte{0: 0xfd, 1: byte(rng.IntN(2) << 7), 8: byte(rng.IntN(4) << 6), 15: byte(rng.IntN(4))})
	}
	ports := []uint16{0, 53, 80}
	for range 200 {
		m := NewServeMux()
		routes := make(map[muxRoute]int)
		var served int
		for i := range 1 + rng.IntN(40) {
			network := []string{"tcp", "udp", "icmp"}[rng.IntN(3)]
			pattern := ""
			if rng.IntN(8) != 0 {
				a := addr()
				pattern = netip.PrefixFrom(a, rng.IntN(a.BitLen()+1)).String()
			}
			if port := ports[rng.IntN(len(ports))]; port != 0 && network != "icmp" {
				// Any address and a port is ":port".
				pattern = strings.TrimPrefix(fmt.Sprintf("[%s]:%d", pattern, port), "[]")
			}
			prefix, port, err := parseMuxPattern(pattern)
			if err != nil {
				t.Fatalf("pattern %q: %v", pattern, err)
			}
			if _, registered := routes[muxRoute{network, prefix, port}]; registered {
				continue
			}
			routes[muxRoute{network, prefix, port}] = i
			m.Handle(network, pattern, HandlerFunc(func(context.Context, Flow) { served = i }))
		}
		for range 200 {
			network := []string{"tcp", "udp", "icmp"}[rng.IntN(3)]
			a := addr()
			switch rng.IntN(8) {
			case 0:
				if a.Is4() {
					a = netip.AddrFrom16(a.As16())
				}
			case 1:
				if a.Is6() {
					a = a.WithZone("eth0")
				}
			}
			f := &testFlow{network: network, target: netip.AddrPortFrom(a, []uint16{53, 80, 443}[rng.IntN(3)])}
			if network == "icmp" {
				f.target = netip.AddrPortFrom(a, 0)
			}
			served = -1
			m.ServeFlow(t.Context(), f)
			want, ok := muxOracle(routes, network, f.target)
			if !ok {
				want = -1
			}
			if served != want || f.rejected != !ok {
				t.Fatalf("%s flow to %v on a ServeMux of %v: served by handler %d, rejected %v; want handler %d, rejected %v", network, f.target, routes, served, f.rejected, want, !ok)
			}
		}
	}
}
