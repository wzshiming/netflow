package dns

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/wzshiming/netflow/addrport"
)

func TestParseUpstream(t *testing.T) {
	for _, test := range []struct {
		name string
		want Upstream
	}{
		{"10.0.0.53:53", Upstream{Network: "tcp", Address: "10.0.0.53:53"}},
		{"tcp://10.0.0.53", Upstream{Network: "tcp", Address: "10.0.0.53:53"}},
		{"udp://10.0.0.53", Upstream{Network: "udp", Address: "10.0.0.53:53"}},
		{"udp://10.0.0.53:5353", Upstream{Network: "udp", Address: "10.0.0.53:5353"}},
		{"udp://[2001:db8::53]", Upstream{Network: "udp", Address: "[2001:db8::53]:53"}},
		{"tls://dns.example", Upstream{Network: "tcp", Address: "dns.example:853", TLS: true, ServerName: "dns.example"}},
		{"tls://10.0.0.53:8853?sni=dns.example", Upstream{Network: "tcp", Address: "10.0.0.53:8853", TLS: true, ServerName: "dns.example"}},
		{"tls://10.0.0.53/", Upstream{Network: "tcp", Address: "10.0.0.53:853", TLS: true, ServerName: "10.0.0.53"}},
	} {
		got, err := ParseUpstream(test.name)
		if err != nil || got != test.want {
			t.Errorf("ParseUpstream(%q) = %+v, %v; want %+v", test.name, got, err, test.want)
		}
		if again, err := ParseUpstream(got.String()); err != nil || again != got {
			t.Errorf("ParseUpstream(%q) = %+v, %v; want %+v back from its String", got.String(), again, err, got)
		}
	}
	for _, name := range []string{
		"quic://10.0.0.53",
		"https://dns.example/dns-query",
		"udp://",
		"udp://10.0.0.53?sni=dns.example",
		"tls://10.0.0.53?sni=dns.example&x=1",
		"udp://user@10.0.0.53",
		"udp://10.0.0.53/path",
		"udp://10.0.0.53#x",
		"udp://%zz",
	} {
		if got, err := ParseUpstream(name); err == nil {
			t.Errorf("ParseUpstream(%q) = %+v, want an error", name, got)
		}
	}
}

func TestUpstreamString(t *testing.T) {
	for _, test := range []struct {
		up   Upstream
		want string
	}{
		{Upstream{Network: "tcp", Address: "10.0.0.53:53"}, "10.0.0.53:53"},
		{Upstream{Network: "udp", Address: "[2001:db8::53]:5353"}, "udp://[2001:db8::53]:5353"},
		{Upstream{Network: "tcp", Address: "dns.example:853", TLS: true, ServerName: "dns.example"}, "tls://dns.example:853"},
		{Upstream{Network: "tcp", Address: "10.0.0.53:853", TLS: true, ServerName: "dns.example"}, "tls://10.0.0.53:853?sni=dns.example"},
	} {
		if got := test.up.String(); got != test.want {
			t.Errorf("%+v.String() = %q, want %q", test.up, got, test.want)
		}
		if back, err := ParseUpstream(test.want); err != nil || back != test.up {
			t.Errorf("ParseUpstream(%q) = %+v, %v; want %+v", test.want, back, err, test.up)
		}
	}
}

// testUpstreamReply returns the reply to query, one A record of 60 s, with the TC bit and no record if truncated.
func testUpstreamReply(query []byte, truncated bool) []byte {
	var q dnsmessage.Message
	if q.Unpack(query) != nil || len(q.Questions) != 1 {
		return nil
	}
	reply := dnsmessage.Message{Header: q.Header, Questions: q.Questions}
	reply.Response, reply.RecursionAvailable, reply.Truncated = true, true, truncated
	if !truncated {
		reply.Answers = []dnsmessage.Resource{testRecord(q.Questions[0].Name.String(), 60, &dnsmessage.AResource{A: [4]byte{192, 0, 2, 1}})}
	}
	packed, _ := reply.Pack()
	return packed
}

// testUDPServer is a DNS server over UDP on loopback.
type testUDPServer struct {
	net.PacketConn
	// drop is how many datagrams of each query ID it drops before it answers one.
	drop int
	// truncated has it answer with the TC bit and no record.
	truncated bool

	mu   sync.Mutex
	seen map[uint16]int
	got  int
}

// testServeDNSOverUDP serves a DNS server over UDP on conn until the test ends.
func testServeDNSOverUDP(t *testing.T, conn net.PacketConn, drop int, truncated bool) *testUDPServer {
	t.Helper()
	s := &testUDPServer{PacketConn: conn, drop: drop, truncated: truncated, seen: make(map[uint16]int)}
	t.Cleanup(func() { conn.Close() })
	go func() {
		buf := make([]byte, maxMessage)
		for {
			n, from, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			if n < 12 {
				continue
			}
			id := uint16(buf[0])<<8 | uint16(buf[1])
			s.mu.Lock()
			s.got++
			s.seen[id]++
			dropped := s.seen[id] <= s.drop
			s.mu.Unlock()
			if dropped {
				continue
			}
			if reply := testUpstreamReply(buf[:n], s.truncated); reply != nil {
				conn.WriteTo(reply, from)
			}
		}
	}()
	return s
}

// datagrams returns how many datagrams the server got.
func (s *testUDPServer) datagrams() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.got
}

// testServeDNSOverTCP answers the length-framed queries of each conn ln accepts until the test ends; it counts the queries in asked.
func testServeDNSOverTCP(t *testing.T, ln net.Listener, asked *atomic.Int32) {
	t.Helper()
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				for {
					query, err := readFrame(conn)
					if err != nil {
						return
					}
					asked.Add(1)
					if writeFrame(conn, testUpstreamReply(query, false)) != nil {
						return
					}
				}
			}()
		}
	}()
}

// testListenUDPAndTCP binds UDP and TCP to one loopback port.
func testListenUDPAndTCP(t *testing.T) (net.PacketConn, net.Listener) {
	t.Helper()
	var last error
	for range 20 {
		packet, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		stream, err := net.Listen("tcp4", packet.LocalAddr().String())
		if err == nil {
			return packet, stream
		}
		packet.Close()
		last = err
	}
	t.Fatalf("no loopback port free over both UDP and TCP: %v", last)
	return nil, nil
}

// testDialer records the networks of its dials, which it makes with a zero net.Dialer.
type testDialer struct {
	mu       sync.Mutex
	networks []string
}

func (d *testDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	d.mu.Lock()
	d.networks = append(d.networks, network+" "+address)
	d.mu.Unlock()
	var dialer net.Dialer
	return dialer.DialContext(ctx, network, address)
}

func (d *testDialer) dials() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.networks...)
}

// testWithResend sets udpResend to d until the test ends.
func testWithResend(t *testing.T, d time.Duration) {
	before := udpResend
	udpResend = d
	t.Cleanup(func() { udpResend = before })
}

func TestAsksUpstreamOverUDP(t *testing.T) {
	packet, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := testServeDNSOverUDP(t, packet, 0, false)
	dialer := &testDialer{}
	address := packet.LocalAddr().String()
	// Without a cache, each query goes upstream, under an ID of its own there.
	h := &Handler{DialContext: dialer.DialContext, Upstreams: []string{"udp://" + address}, CacheSize: -1}
	s := testServeUDP(t, h, testClient)
	for _, id := range []uint16{0x1234, 0x4321} {
		testExpectAnswered(t, s.ask(t, testAsk(t, "example.com.").withID(id), testServer), id, "example.com.", 1)
	}
	if dials := dialer.dials(); len(dials) != 1 || dials[0] != "udp "+address {
		t.Errorf("dials = %q, want the one socket of udp %s", dials, address)
	}
	if got := server.datagrams(); got != 2 {
		t.Errorf("the server got %d datagrams, want 2", got)
	}
}

func TestAsksUpstreamOverUDPFromSocketOfListenPacket(t *testing.T) {
	packet, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := testServeDNSOverUDP(t, packet, 0, false)
	dialer := &testDialer{}
	var mu sync.Mutex
	var listens []string
	address := packet.LocalAddr().String()
	listen := func(ctx context.Context, network, address string) (net.PacketConn, error) {
		up, ok := UpstreamOf(ctx)
		mu.Lock()
		listens = append(listens, network+" "+address)
		mu.Unlock()
		if want := (Upstream{Network: "udp", Address: packet.LocalAddr().String()}); !ok || up != want {
			t.Errorf("UpstreamOf the ctx of ListenPacket = %+v, %v; want %+v", up, ok, want)
		}
		var config net.ListenConfig
		return config.ListenPacket(ctx, network, address)
	}
	h := &Handler{DialContext: dialer.DialContext, ListenPacket: listen, Upstreams: []string{"udp://" + address}, CacheSize: -1}
	s := testServeUDP(t, h, testClient)
	for _, id := range []uint16{0x1234, 0x4321} {
		testExpectAnswered(t, s.ask(t, testAsk(t, "example.com.").withID(id), testServer), id, "example.com.", 1)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(listens) != 1 || listens[0] != "udp4 :0" {
		t.Errorf("listens = %q, want the one socket of udp4 :0", listens)
	}
	if dials := dialer.dials(); len(dials) != 0 {
		t.Errorf("dials = %q, want none", dials)
	}
	if got := server.datagrams(); got != 2 {
		t.Errorf("the server got %d datagrams, want 2", got)
	}
}

// A server ListenPacket has no socket for, as it says with errors.ErrUnsupported, is dialled with DialContext; a
// ListenPacket that fails otherwise fails the server without a dial.
func TestDialsUDPUpstreamThatListenPacketHasNoSocketFor(t *testing.T) {
	for _, test := range []struct {
		name     string
		err      error
		answered bool
	}{
		{"unsupported", fmt.Errorf("no socket: %w", errors.ErrUnsupported), true},
		{"failed", errors.New("tt: listen failed"), false},
	} {
		t.Run(test.name, func(t *testing.T) {
			packet, err := net.ListenPacket("udp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			testServeDNSOverUDP(t, packet, 0, false)
			dialer := &testDialer{}
			address := packet.LocalAddr().String()
			listen := func(context.Context, string, string) (net.PacketConn, error) { return nil, test.err }
			h := &Handler{DialContext: dialer.DialContext, ListenPacket: listen, Upstreams: []string{"udp://" + address}, CacheSize: -1}
			m := testServeUDP(t, h, testClient).ask(t, testAsk(t, "example.com.").query, testServer)
			dials := dialer.dials()
			if test.answered {
				testExpectAnswered(t, m, 0x1234, "example.com.", 1)
				if len(dials) != 1 || dials[0] != "udp "+address {
					t.Errorf("dials = %q, want the one of udp %s", dials, address)
				}
				return
			}
			testExpectFailed(t, m, 0x1234, "example.com.", dnsmessage.RCodeServerFailure)
			if len(dials) != 0 {
				t.Errorf("dials = %q, want none after ListenPacket failed", dials)
			}
		})
	}
}

// The ctx of a dial carries the server dialled, as UpstreamOf returns it.
func TestDialContextIsToldItsUpstream(t *testing.T) {
	var got []Upstream
	var mu sync.Mutex
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		up, ok := UpstreamOf(ctx)
		if !ok {
			t.Errorf("the ctx of the dial of %s %s carries no Upstream", network, address)
		}
		mu.Lock()
		got = append(got, up)
		mu.Unlock()
		return nil, errors.New("tt: refused")
	}
	h := &Handler{DialContext: dial, Upstreams: []string{"10.0.0.53:53", "tls://10.0.0.54?sni=dns.example"}, CacheSize: -1}
	testServeUDP(t, h, testClient).ask(t, testAsk(t, "example.com.").query, testServer)
	want := []Upstream{
		{Network: "tcp", Address: "10.0.0.53:53"},
		{Network: "tcp", Address: "10.0.0.54:853", TLS: true, ServerName: "dns.example"},
	}
	mu.Lock()
	defer mu.Unlock()
	if !slices.Equal(got, want) {
		t.Errorf("dials were told %+v, want %+v", got, want)
	}
	if _, ok := UpstreamOf(context.Background()); ok {
		t.Error("UpstreamOf a ctx of no dial reports an Upstream")
	}
}

func TestPeerConnReadsTheDatagramsOfItsPeerAlone(t *testing.T) {
	listen := func(network string) net.PacketConn {
		t.Helper()
		c, err := net.ListenPacket(network, "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	peer, stranger := listen("udp4"), listen("udp4")
	conn, err := listenPeer(context.Background(), func(ctx context.Context, network, address string) (net.PacketConn, error) {
		var config net.ListenConfig
		return config.ListenPacket(ctx, network, "127.0.0.1:0")
	}, addrport.Of(peer.LocalAddr()))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if conn.RemoteAddr().String() != peer.LocalAddr().String() {
		t.Errorf("RemoteAddr = %v, want %v", conn.RemoteAddr(), peer.LocalAddr())
	}
	if _, err := conn.Write([]byte("query")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 16)
	peer.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, from, err := peer.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "query" {
		t.Fatalf("the peer read %q, %v; want the query", buf[:n], err)
	}
	stranger.WriteTo([]byte("stranger"), from)
	peer.WriteTo([]byte("reply"), from)
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if n, err := conn.Read(buf); err != nil || string(buf[:n]) != "reply" {
		t.Errorf("Read = %q, %v; want the reply of the peer alone", buf[:n], err)
	}
}

func TestResendsUDPQueryWhoseReplyIsLate(t *testing.T) {
	testWithResend(t, 50*time.Millisecond)
	packet, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := testServeDNSOverUDP(t, packet, 2, false)
	h := &Handler{Upstreams: []string{"udp://" + packet.LocalAddr().String()}, IdleTimeout: 5 * time.Second}
	s := testServeUDP(t, h, testClient)
	start := time.Now()
	testExpectAnswered(t, s.ask(t, testAsk(t, "example.com.").query, testServer), 0x1234, "example.com.", 1)
	if got := server.datagrams(); got != 3 {
		t.Errorf("the server got %d datagrams, want the query and 2 sends again", got)
	}
	// Sent at 0, 50ms and 150ms: the wait doubles.
	if took := time.Since(start); took < 150*time.Millisecond {
		t.Errorf("answered after %v, want after the waits of 50ms and 100ms", took)
	}
}

func TestAsksTruncatedUDPReplyAgainOverTCP(t *testing.T) {
	packet, stream := testListenUDPAndTCP(t)
	testServeDNSOverUDP(t, packet, 0, true)
	var overTCP atomic.Int32
	testServeDNSOverTCP(t, stream, &overTCP)
	dialer := &testDialer{}
	address := packet.LocalAddr().String()
	h := &Handler{DialContext: dialer.DialContext, Upstreams: []string{"udp://" + address}}
	c := testServeTCP(t, h, testServer)
	testExpectAnswered(t, c.ask(t, testAsk(t, "example.com.").query), 0x1234, "example.com.", 1)
	if overTCP.Load() != 1 {
		t.Errorf("asked over TCP %d times, want once", overTCP.Load())
	}
	if dials, want := dialer.dials(), []string{"udp " + address, "tcp " + address}; len(dials) != 2 || dials[0] != want[0] || dials[1] != want[1] {
		t.Errorf("dials = %q, want %q", dials, want)
	}
}

func TestAnswersTruncatedUDPReplyWhenTCPFails(t *testing.T) {
	packet, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	testServeDNSOverUDP(t, packet, 0, true)
	failing := func(ctx context.Context, network, address string) (net.Conn, error) {
		if network == "tcp" {
			return nil, errors.New("no TCP")
		}
		var dialer net.Dialer
		return dialer.DialContext(ctx, network, address)
	}
	h := &Handler{DialContext: failing, Upstreams: []string{"udp://" + packet.LocalAddr().String()}}
	c := testServeTCP(t, h, testServer)
	m := c.ask(t, testAsk(t, "example.com.").query)
	if !m.Response || m.ID != 0x1234 || !m.Truncated || m.RCode != dnsmessage.RCodeSuccess || len(m.Answers) != 0 {
		t.Fatalf("reply = %s, want the truncated reply of the server over UDP", testRender(m))
	}
}

// testCertificate returns a certificate for name and 127.0.0.1, signed by itself, and the pool that trusts it.
func testCertificate(t *testing.T, name string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: name},
		DNSNames:              []string{name},
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(parsed)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pool
}

// testTLSServer is a DNS server over TLS on loopback, which records the server name and resumption of each conn.
type testTLSServer struct {
	net.Listener
	asked atomic.Int32

	mu    sync.Mutex
	conns []tls.ConnectionState
	open  []net.Conn
}

func testServeDNSOverTLS(t *testing.T, certificate tls.Certificate) *testTLSServer {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &testTLSServer{Listener: ln}
	t.Cleanup(func() { ln.Close(); s.closeAll() })
	config := &tls.Config{Certificates: []tls.Certificate{certificate}}
	go func() {
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			conn := tls.Server(raw, config)
			go func() {
				defer conn.Close()
				if conn.Handshake() != nil {
					return
				}
				s.mu.Lock()
				s.conns = append(s.conns, conn.ConnectionState())
				s.open = append(s.open, conn)
				s.mu.Unlock()
				for {
					query, err := readFrame(conn)
					if err != nil {
						return
					}
					s.asked.Add(1)
					if writeFrame(conn, testUpstreamReply(query, false)) != nil {
						return
					}
				}
			}()
		}
	}()
	return s
}

// closeAll closes the conns open, as a server that closes its idle conns does.
func (s *testTLSServer) closeAll() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, conn := range s.open {
		conn.Close()
	}
	s.open = nil
}

func (s *testTLSServer) states() []tls.ConnectionState {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]tls.ConnectionState(nil), s.conns...)
}

func TestAsksUpstreamOverTLSAndResumesItsSession(t *testing.T) {
	certificate, pool := testCertificate(t, "dns.test")
	server := testServeDNSOverTLS(t, certificate)
	h := &Handler{
		Upstreams: []string{"tls://" + server.Addr().String() + "?sni=dns.test"},
		TLSConfig: &tls.Config{RootCAs: pool},
		CacheSize: -1,
	}
	s := testServeUDP(t, h, testClient)
	testExpectAnswered(t, s.ask(t, testAsk(t, "example.com.").query, testServer), 0x1234, "example.com.", 1)
	server.closeAll()
	// The query after the conn closed goes once more on a new one, which resumes the session.
	testExpectAnswered(t, s.ask(t, testAsk(t, "example.com.").withID(0x4321), testServer), 0x4321, "example.com.", 1)
	states := server.states()
	if len(states) != 2 {
		t.Fatalf("the server had %d conns, want 2", len(states))
	}
	for i, state := range states {
		if state.ServerName != "dns.test" {
			t.Errorf("conn %d: server name %q, want dns.test", i, state.ServerName)
		}
	}
	if states[0].DidResume || !states[1].DidResume {
		t.Errorf("resumed = %v, %v; want the second conn alone to resume the session of the first", states[0].DidResume, states[1].DidResume)
	}
	if h.TLSConfig.ClientSessionCache != nil {
		t.Error("TLSConfig got a session cache, want it left as it was")
	}
}

func TestAnswersSERVFAILWhenTLSUpstreamFailsVerification(t *testing.T) {
	certificate, _ := testCertificate(t, "dns.test")
	server := testServeDNSOverTLS(t, certificate)
	for _, test := range []struct {
		name     string
		upstream string
		config   *tls.Config
	}{
		{"not trusted", "tls://" + server.Addr().String() + "?sni=dns.test", nil},
		{"other name", "tls://" + server.Addr().String() + "?sni=other.test", func() *tls.Config {
			_, pool := testCertificate(t, "dns.test")
			return &tls.Config{RootCAs: pool}
		}()},
	} {
		t.Run(test.name, func(t *testing.T) {
			h := &Handler{Upstreams: []string{test.upstream}, TLSConfig: test.config, IdleTimeout: 2 * time.Second}
			s := testServeUDP(t, h, testClient)
			testExpectFailed(t, s.ask(t, testAsk(t, "example.com.").query, testServer), 0x1234, "example.com.", dnsmessage.RCodeServerFailure)
			if asked := server.asked.Load(); asked != 0 {
				t.Errorf("the server was asked %d queries, want none", asked)
			}
		})
	}
}

func TestAnswersSERVFAILForUpstreamOfUnknownSchemeWithoutDialling(t *testing.T) {
	up := &fakeUpstream{}
	h := &Handler{DialContext: up.DialContext, Upstreams: []string{"quic://" + testServer.String()}}
	s := testServeUDP(t, h, testClient)
	testExpectFailed(t, s.ask(t, testAsk(t, "example.com.").query, testServer), 0x1234, "example.com.", dnsmessage.RCodeServerFailure)
	if dials := up.recorded(); len(dials) != 0 {
		t.Errorf("dials = %v, want none", dials)
	}
}

func TestAsksNextUpstreamAfterAnUnknownScheme(t *testing.T) {
	up := &fakeUpstream{}
	h := &Handler{DialContext: up.DialContext, Upstreams: []string{"quic://" + testServer.String(), "tcp://" + testOther.String()}}
	s := testServeUDP(t, h, testClient)
	testExpectAnswered(t, s.ask(t, testAsk(t, "example.com.").query, testServer), 0x1234, "example.com.", 1)
	if dials := up.recorded(); len(dials) != 1 || dials[0].network != "tcp" || dials[0].address != testOther.String() {
		t.Errorf("dials = %v, want the one over tcp to %v", dials, testOther)
	}
}
