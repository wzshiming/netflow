package rule

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/flowtest"
)

// servedBy records which handler served a flow, with the name of its rule and its domain.
type servedBy struct {
	mu               sync.Mutex
	by, name, domain string
}

func (s *servedBy) handler(by string) netflow.Handler {
	return netflow.HandlerFunc(func(ctx context.Context, f netflow.Flow) {
		s.mu.Lock()
		s.by, s.name, s.domain = by, NameOf(ctx), netflow.Domain(ctx)
		s.mu.Unlock()
	})
}

func (s *servedBy) get() (by, name, domain string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	by, name, domain = s.by, s.name, s.domain
	s.by, s.name, s.domain = "", "", ""
	return by, name, domain
}

func parseRules(t *testing.T, texts ...string) []Rule {
	t.Helper()
	var rules []Rule
	for _, text := range texts {
		r, err := Parse(text)
		if err != nil {
			t.Fatalf("Parse(%q): %v", text, err)
		}
		rules = append(rules, r)
	}
	return rules
}

func fixed(m *Matcher) func() *Matcher { return func() *Matcher { return m } }

func TestHandlerDecidesByTheFirstRule(t *testing.T) {
	var s servedBy
	h := &Handler{
		Matcher: fixed(NewMatcher(parseRules(t,
			"reject:udp->443",
			"pass->@reserved,@local",
			"office=tcp->@office",
			"dns=udp->53",
			"lan=tcp<-172.16.0.0/12",
			"tcp",
		), Sets{"office": {netip.MustParsePrefix("1.2.3.0/24")}})),
		Capture: s.handler("capture"),
		Pass:    s.handler("pass"),
		IsLocal: func(addr netip.Addr) bool { return addr == netip.MustParseAddr("198.51.100.7") },
	}
	for _, test := range []struct {
		network, target, client string
		by, name                string
		rejected                bool
	}{
		{"udp", "192.0.2.1:443", "", "", "", true},
		{"tcp", "10.1.2.3:80", "", "pass", "", false},
		{"tcp", "198.51.100.7:80", "", "pass", "", false},
		{"tcp", "[::ffff:1.2.3.9]:22", "", "capture", "office", false},
		{"udp", "8.8.8.8:53", "", "capture", "dns", false},
		{"tcp", "8.8.8.8:443", "172.16.0.2:40000", "capture", "lan", false},
		{"tcp", "[2001:4860::8888]:443", "", "capture", "", false},
		// No rule matches it.
		{"udp", "8.8.8.8:123", "", "pass", "", false},
		// ICMP is no traffic of a rule.
		{"icmp", "10.0.0.1:0", "", "capture", "", false},
		// The target of the flow is not known: without OfPort no rule takes it, and it cannot be relayed.
		{"udp", "0.0.0.0:443", "", "capture", "", false},
		{"udp", "0.0.0.0:53", "", "capture", "", false},
	} {
		if test.client == "" {
			test.client = "198.18.0.1:50000"
		}
		f := flowtest.NewFlow(test.network, netip.MustParseAddrPort(test.target), netip.MustParseAddrPort(test.client), nil)
		h.ServeFlow(context.Background(), f)
		by, name, _ := s.get()
		if by != test.by || name != test.name || f.Rejected() != test.rejected {
			t.Errorf("%s %s from %s: served by %q, rule %q, rejected %v; want %q, %q, %v", test.network, test.target, test.client, by, name, f.Rejected(), test.by, test.name, test.rejected)
		}
	}
}

// TestHandlerWithoutMatcher checks that every flow is served by Capture without rules, and that a nil Capture or Pass rejects the flows it would serve.
func TestHandlerWithoutMatcher(t *testing.T) {
	var s servedBy
	client := netip.MustParseAddrPort("198.18.0.1:50000")
	for _, h := range []*Handler{{Capture: s.handler("capture")}, {Matcher: fixed(nil), Capture: s.handler("capture")}} {
		f := flowtest.NewFlow("udp", netip.MustParseAddrPort("8.8.8.8:123"), client, nil)
		h.ServeFlow(context.Background(), f)
		if by, _, _ := s.get(); by != "capture" {
			t.Errorf("a flow without rules was served by %q, want capture", by)
		}
	}
	h := &Handler{Matcher: fixed(NewMatcher(parseRules(t, "pass->@reserved", "tcp"), nil))}
	for _, target := range []string{"8.8.8.8:443", "10.0.0.1:443"} {
		f := flowtest.NewFlow("tcp", netip.MustParseAddrPort(target), client, nil)
		h.ServeFlow(context.Background(), f)
		if !f.Rejected() {
			t.Errorf("the flow to %s was not rejected without Capture and Pass", target)
		}
	}
}

// TestHandlerSource checks that the rules of sources match the source Source tells, and none of a flow whose source is not known.
func TestHandlerSource(t *testing.T) {
	sources := map[netip.AddrPort]netip.AddrPort{
		netip.MustParseAddrPort("1.2.3.4:443"): netip.MustParseAddrPort("192.168.1.5:50000"),
		netip.MustParseAddrPort("1.2.3.5:443"): netip.MustParseAddrPort("10.0.0.5:50000"),
	}
	h := &Handler{
		Matcher: fixed(NewMatcher(parseRules(t, "lan=tcp<-192.168.1.0/24"), nil)),
		Source:  func(f netflow.Flow) netip.AddrPort { return sources[f.Target()] },
	}
	for _, test := range []struct{ target, want string }{
		{"1.2.3.4:443", "lan"},
		{"1.2.3.5:443", ""},
		{"1.2.3.6:443", ""},
	} {
		target := netip.MustParseAddrPort(test.target)
		f := flowtest.NewFlow("tcp", target, netip.AddrPortFrom(target.Addr(), 50000), nil)
		if r, _, _ := h.RuleOf(f); r.Name != test.want {
			t.Errorf("the rule of the flow to %s is named %q, want %q", test.target, r.Name, test.want)
		}
	}
}

// TestHandlerUnmatched checks that a Handler with Unmatched serves by Pass only what sniffing found the rules let through, and by Unmatched what no rule is found to take.
func TestHandlerUnmatched(t *testing.T) {
	var s servedBy
	sources := map[netip.AddrPort]netip.AddrPort{netip.MustParseAddrPort("1.2.3.4:443"): netip.MustParseAddrPort("192.168.1.5:50000")}
	h := &Handler{
		Matcher:      fixed(NewMatcher(parseRules(t, "pass:ssh", "lan=tcp<-192.168.1.0/24"), nil)),
		Capture:      s.handler("capture"),
		Pass:         s.handler("pass"),
		Unmatched:    s.handler("unmatched"),
		SniffTimeout: 200 * time.Millisecond,
		Source:       func(f netflow.Flow) netip.AddrPort { return sources[f.Target()] },
	}
	for _, test := range []struct {
		target, send, by, name string
	}{
		{"1.2.3.4:443", "SSH-2.0-test\r\n", "pass", ""},
		{"1.2.3.4:443", "hello", "capture", "lan"},
	} {
		conn, client := net.Pipe()
		go client.Write([]byte(test.send))
		target := netip.MustParseAddrPort(test.target)
		h.ServeFlow(t.Context(), flowtest.NewFlow("tcp", target, netip.AddrPortFrom(target.Addr(), 50000), conn))
		client.Close()
		if by, name, _ := s.get(); by != test.by || name != test.name {
			t.Errorf("%q to %s: served by %q, rule %q; want %q, %q", test.send, test.target, by, name, test.by, test.name)
		}
	}

	// The source of a flow no rule sniffs is not known: no rule is found to take it, Unmatched serves it.
	h.Matcher = fixed(NewMatcher(parseRules(t, "lan=tcp<-192.168.1.0/24"), nil))
	f := flowtest.NewFlow("tcp", netip.MustParseAddrPort("1.2.3.5:443"), netip.MustParseAddrPort("1.2.3.5:50000"), nil)
	h.ServeFlow(t.Context(), f)
	if by, name, _ := s.get(); by != "unmatched" || name != "" {
		t.Errorf("a flow of an unknown source was served by %q, rule %q; want unmatched without a rule", by, name)
	}
}

// TestHandlerSniffs checks that the flows whose rule depends on their protocol or their domain are sniffed and served as that rule says, and the others handed over unaccepted.
func TestHandlerSniffs(t *testing.T) {
	var s servedBy
	rules := parseRules(t, "reject:tls->*.ads.example", "pass:ssh", "web=http->*.example.com", "pass->example.org", "strange=tcp:unknown->443", "tcp")
	h := &Handler{
		Matcher:      fixed(NewMatcher(rules, nil)),
		Capture:      s.handler("capture"),
		Pass:         s.handler("pass"),
		SniffTimeout: 200 * time.Millisecond,
		// The rule of a flow of an unknown target is the one Find takes it for, by its port.
		OfPort: func(m *Matcher, t Traffic) (Rule, bool, bool) {
			r, ok, sniff := m.Find(t)
			return r, ok && r.Action.Captures(), sniff
		},
	}
	hello := func(name string) func(net.Conn) {
		return func(c net.Conn) { tls.Client(c, &tls.Config{ServerName: name}).Handshake() }
	}
	write := func(s string) func(net.Conn) { return func(c net.Conn) { c.Write([]byte(s)) } }
	for _, target := range []string{"1.2.3.4:443", "0.0.0.0:443"} {
		for _, test := range []struct {
			name             string
			send             func(net.Conn)
			by, rule, domain string
		}{
			{"tls of a domain the rules reject", hello("x.ads.example"), "", "", ""},
			{"tls of another domain", hello("www.example.net"), "capture", "", "www.example.net"},
			{"ssh", write("SSH-2.0-test\r\n"), "pass", "", ""},
			{"http of a domain the rules name", write("GET / HTTP/1.1\r\nHost: www.example.com\r\n\r\n"), "capture", "web", "www.example.com"},
			{"http of a domain the rules let through", write("GET / HTTP/1.1\r\nHost: example.org\r\n\r\n"), "pass", "", "example.org"},
			{"another protocol", write("hello"), "capture", "strange", ""},
			{"a client that sends nothing", func(net.Conn) {}, "capture", "strange", ""},
		} {
			// What the rules let through of an unknown target goes to Capture, which it cannot be relayed from.
			if test.by == "pass" && target == "0.0.0.0:443" {
				test.by = "capture"
			}
			t.Run(target+" "+test.name, func(t *testing.T) {
				conn, client := net.Pipe()
				defer client.Close()
				go test.send(client)
				f := flowtest.NewFlow("tcp", netip.MustParseAddrPort(target), netip.MustParseAddrPort("192.168.1.5:40000"), conn)
				h.ServeFlow(t.Context(), f)
				if by, name, domain := s.get(); by != test.by || name != test.rule || domain != test.domain {
					t.Errorf("served by %q, rule %q, domain %q; want %q, %q, %q", by, name, domain, test.by, test.rule, test.domain)
				}
			})
		}
	}

	// A flow whose rule needs no sniffing is handed over as it is.
	f := flowtest.NewFlow("udp", netip.MustParseAddrPort("1.2.3.4:443"), netip.MustParseAddrPort("192.168.1.5:40000"), nil)
	var accepted bool
	h = &Handler{Matcher: fixed(NewMatcher(rules[:3], nil)), Pass: netflow.HandlerFunc(func(_ context.Context, f netflow.Flow) { accepted = f.(flowtest.Flow).Accepted() })}
	h.ServeFlow(t.Context(), f)
	if accepted || f.Rejected() {
		t.Errorf("a flow no rule sniffs was accepted %v, rejected %v, want it handed over unaccepted", accepted, f.Rejected())
	}
}

// TestLocalAddrs checks that the addresses of the machine are listed once for every flow that comes within localAddrsTTL, and again after it.
func TestLocalAddrs(t *testing.T) {
	var lists atomic.Int32
	addrs := []net.Addr{
		&net.IPNet{IP: net.ParseIP("192.168.1.5"), Mask: net.CIDRMask(24, 32)},
		&net.IPNet{IP: net.ParseIP("2001:db8::5"), Mask: net.CIDRMask(64, 128)},
	}
	var fail atomic.Bool
	var clock sync.Mutex
	now := time.Unix(1000, 0)
	l := &localAddrs{
		list: func() ([]net.Addr, error) {
			lists.Add(1)
			if fail.Load() {
				return nil, errors.New("no interfaces")
			}
			return addrs, nil
		},
		now: func() time.Time {
			clock.Lock()
			defer clock.Unlock()
			return now
		},
	}
	for _, test := range []struct {
		addr string
		want bool
	}{
		{"192.168.1.5", true},
		{"::ffff:192.168.1.5", true},
		{"2001:db8::5", true},
		{"192.168.1.6", false},
		{"1.2.3.4", false},
	} {
		if got := l.contains(netip.MustParseAddr(test.addr)); got != test.want {
			t.Errorf("contains(%s) = %v, want %v", test.addr, got, test.want)
		}
	}
	if n := lists.Load(); n != 1 {
		t.Fatalf("the addresses were listed %d times within their TTL, want once", n)
	}

	// Many flows at once list them once more after the TTL.
	clock.Lock()
	now = now.Add(localAddrsTTL)
	clock.Unlock()
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() { l.contains(netip.MustParseAddr("192.168.1.5")) })
	}
	wg.Wait()
	if n := lists.Load(); n != 2 {
		t.Fatalf("the addresses were listed %d times in all after their TTL, want twice", n)
	}

	clock.Lock()
	now = now.Add(localAddrsTTL)
	clock.Unlock()
	fail.Store(true)
	if l.contains(netip.MustParseAddr("2001:db8::5")) {
		t.Error("an address is taken for one of the machine when they cannot be listed")
	}
}

func BenchmarkLocalAddrs(b *testing.B) {
	addr := netip.MustParseAddr("93.184.216.34")
	b.ReportAllocs()
	for b.Loop() {
		machineAddrs.contains(addr)
	}
}

func TestIsMachineAddrTellsTheAddressesOfTheInterfaces(t *testing.T) {
	addrs, err := net.InterfaceAddrs()
	if err != nil || len(addrs) == 0 {
		t.Skipf("the interfaces of the machine cannot be listed: %v", err)
	}
	for _, a := range addrs {
		p, err := netip.ParsePrefix(a.String())
		if err != nil {
			continue
		}
		if !IsMachineAddr(p.Addr()) {
			t.Errorf("IsMachineAddr(%v) = false, want true for an address of an interface", p.Addr())
		}
	}
	if IsMachineAddr(netip.MustParseAddr("192.0.2.254")) {
		t.Error("IsMachineAddr(192.0.2.254) = true, want false for a documentation address")
	}
}
