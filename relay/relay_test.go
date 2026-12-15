package relay

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	nethttp "net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/flowlog"
	"github.com/wzshiming/netflow/flowtest"
	"github.com/wzshiming/netflow/handler/dns"
)

// syncBuffer is a bytes.Buffer safe to read while the log writes it.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// testCaptureLog returns what the log package writes until the test ends, without its date and time.
func testCaptureLog(t *testing.T) *syncBuffer {
	logged := &syncBuffer{}
	flags, out := log.Flags(), log.Writer()
	log.SetFlags(0)
	log.SetOutput(logged)
	t.Cleanup(func() {
		log.SetFlags(flags)
		log.SetOutput(out)
	})
	return logged
}

var (
	refusedDial   = (&net.Dialer{Control: func(string, string, syscall.RawConn) error { return errors.New("dial refused") }}).DialContext
	refusedListen = func(context.Context, string, string) (net.PacketConn, error) {
		return nil, errors.New("listen refused")
	}
	refusedICMP = &net.ListenConfig{Control: func(string, string, syscall.RawConn) error { return errors.New("socket refused") }}
)

// testClient is the source of every flow the tests serve.
var testClient = netip.MustParseAddrPort("198.18.0.1:4000")

// testServeUDP serves the handler with the DNS servers dnsServers a UDP flow to target carrying one datagram, as testServeLogged does.
func testServeUDP(t *testing.T, dnsServers, target, until string) string {
	to := netip.MustParseAddrPort(target)
	session := flowtest.NewSession(testClient, to)
	// A DNS query for the A record of example.com: the mirror at port 53 answers nothing else.
	session.Send([]byte("\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01"), to)
	return testServeLogged(t, dnsServers, flowtest.NewFlow("udp", to, testClient, session), until)
}

// testServeLogged serves f with the handler of the space-separated DNS servers of dnsServers, through dial and listen functions that all fail, until it logged until, and returns what it logged once ServeFlow returned.
func testServeLogged(t *testing.T, dnsServers string, f flowtest.Flow, until string) string {
	logged := testCaptureLog(t)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		Config{DNS: strings.Fields(dnsServers)}.Handler(refusedDial, refusedListen).ServeFlow(ctx, f)
	}()
	for deadline := time.Now().Add(5 * time.Second); !strings.Contains(logged.String(), until); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("logged %q 5s after serving a %s flow to %v, want it to hold %q", logged.String(), f.Network(), f.Target(), until)
		}
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("ServeFlow of a %s flow to %v did not return 5s after its ctx ended", f.Network(), f.Target())
	}
	return logged.String()
}

// The dials and listens of these tests all fail, so each shows as the line flowlog logs for a failure.
const (
	testFlowLine53   = "198.18.0.1:4000 -> udp 192.0.2.53:53\n"
	testDialServer   = "198.18.0.1:4000 -> tcp 192.0.2.53:53: dial tcp 192.0.2.53:53: dial refused\n"
	testDialTarget   = "198.18.0.1:4000 -> tcp 203.0.113.5:5353: dial tcp 203.0.113.5:5353: dial refused\n"
	testDialTarget2  = "198.18.0.1:4000 -> tcp 203.0.113.6:53: dial tcp 203.0.113.6:53: dial refused\n"
	testListenPacket = "198.18.0.1:4000 -> udp4 :0: listen refused\n"
)

func TestHandlerAsksServerOfUDPPort53OverTCP(t *testing.T) {
	logged := testServeUDP(t, "", "192.0.2.53:53", testDialServer)
	if !strings.HasPrefix(logged, testFlowLine53+testDialServer) {
		t.Errorf("logged %q, want first the flow's line and then the failed tcp dial %q", logged, testDialServer)
	}
}

func TestHandlerAsksTheDNSServerForUDPPort53OverTCP(t *testing.T) {
	logged := testServeUDP(t, "203.0.113.5:5353", "192.0.2.53:53", testDialTarget)
	if !strings.HasPrefix(logged, testFlowLine53+testDialTarget) {
		t.Errorf("logged %q, want first the flow's line and then the failed tcp dial %q to the DNS server", logged, testDialTarget)
	}
}

func TestHandlerAsksTheNextDNSServerWhenOneFails(t *testing.T) {
	logged := testServeUDP(t, "203.0.113.5:5353 203.0.113.6:53", "192.0.2.53:53", testDialTarget2)
	if !strings.HasPrefix(logged, testFlowLine53+testDialTarget+testDialTarget2) {
		t.Errorf("logged %q, want the failed tcp dial to the first DNS server and then the one to the second", logged)
	}
}

func TestHandlerDoesNotDialTCPForOtherUDPPorts(t *testing.T) {
	for _, dnsServers := range []string{"", "203.0.113.5:5353"} {
		if logged := testServeUDP(t, dnsServers, "192.0.2.53:5353", " closed: "); strings.Contains(logged, " -> tcp ") {
			t.Errorf("logged %q for UDP to port 5353 with DNS %q, want no tcp dial", logged, dnsServers)
		}
	}
}

func TestHandlerListensPacketsForOtherUDPPorts(t *testing.T) {
	want := "198.18.0.1:4000 -> udp 192.0.2.53:5353\n" + testListenPacket
	if logged := testServeUDP(t, "", "192.0.2.53:5353", testListenPacket); !strings.HasPrefix(logged, want) {
		t.Errorf("logged %q for UDP to port 5353, want first the flow's line and then the failed full cone ListenPacket %q", logged, testListenPacket)
	}
}

func TestHandlerDialsTCPToTheFlowsTarget(t *testing.T) {
	conn, peer := net.Pipe()
	t.Cleanup(func() {
		conn.Close()
		peer.Close()
	})
	to := netip.MustParseAddrPort("192.0.2.9:443")
	logged := testServeLogged(t, "", flowtest.NewFlow("tcp", to, testClient, conn), " rejected\n")
	want := "198.18.0.1:4000 -> tcp 192.0.2.9:443\n198.18.0.1:4000 -> tcp 192.0.2.9:443: dial tcp 192.0.2.9:443: dial refused\n198.18.0.1:4000 -> tcp 192.0.2.9:443 rejected\n"
	if logged != want {
		t.Errorf("logged %q, want the flow's line, its failed dial and its rejection:\n%s", logged, want)
	}
}

// flowConn is a conn with the addresses of a tcp flow's: its RemoteAddr testClient and its LocalAddr the target.
type flowConn struct {
	net.Conn
	target netip.AddrPort
}

func (c flowConn) RemoteAddr() net.Addr { return net.TCPAddrFromAddrPort(testClient) }
func (c flowConn) LocalAddr() net.Addr  { return net.TCPAddrFromAddrPort(c.target) }

func TestHandlerAsksTheDNSServerForTCPPort53(t *testing.T) {
	conn, peer := net.Pipe()
	t.Cleanup(func() {
		conn.Close()
		peer.Close()
	})
	go peer.Write([]byte("\x00\x1d\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01"))
	target := netip.MustParseAddrPort("192.0.2.53:53")
	logged := testServeLogged(t, "203.0.113.5:5353", flowtest.NewFlow("tcp", target, testClient, flowConn{conn, target}), testDialTarget)
	if !strings.HasPrefix(logged, "198.18.0.1:4000 -> tcp 192.0.2.53:53\n"+testDialTarget) {
		t.Errorf("logged %q, want first the flow's line and then the failed tcp dial %q to the DNS server", logged, testDialTarget)
	}
}

func TestHandlerRejectsAnICMPSessionWithoutASocket(t *testing.T) {
	testCaptureLog(t)
	for _, c := range []Config{{ICMP: true, ICMPListenConfig: refusedICMP}, {}} {
		conn, peer := net.Pipe()
		t.Cleanup(func() {
			conn.Close()
			peer.Close()
		})
		served := flowtest.NewFlow("icmp", netip.MustParseAddrPort("192.0.2.9:0"), netip.MustParseAddrPort("198.18.0.1:7"), conn)
		c.Handler(nil, nil).ServeFlow(t.Context(), served)
		if !served.Rejected() {
			t.Errorf("icmp flow not rejected with ICMP %v though no ICMP socket can be opened", c.ICMP)
		}
	}
}

func TestHandlerAnswersICMPEchoToItsOwnAddresses(t *testing.T) {
	testCaptureLog(t)
	conn, peer := net.Pipe()
	t.Cleanup(func() {
		conn.Close()
		peer.Close()
	})
	served := flowtest.NewFlow("icmp", netip.MustParseAddrPort("198.18.0.1:0"), netip.MustParseAddrPort("198.18.0.2:7"), conn)
	c := Config{ICMP: true, ICMPListenConfig: refusedICMP, Echo: []netip.Addr{netip.MustParseAddr("198.18.0.1")}}
	go c.Handler(nil, nil).ServeFlow(t.Context(), served)
	peer.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := peer.Write([]byte{8, 0, 0, 0, 0, 7, 0, 1, 'x'}); err != nil {
		t.Fatalf("echo request to an Echo address: %v", err)
	}
	reply := make([]byte, 64)
	n, err := peer.Read(reply)
	if want := []byte{0, 0, 0, 0, 0, 7, 0, 1, 'x'}; err != nil || !bytes.Equal(reply[:n], want) {
		t.Fatalf("echo request to an Echo address got % x, %v, want the echo reply % x without any socket", reply[:n], err, want)
	}
}

func TestHandlerServesTheReadyPage(t *testing.T) {
	testCaptureLog(t)
	var dials syncBuffer
	dial := (&net.Dialer{Control: func(_, address string, _ syscall.RawConn) error {
		fmt.Fprintln(&dials, address)
		return errors.New("dial refused")
	}}).DialContext
	addrs := []netip.Addr{netip.MustParseAddr("198.18.0.2"), netip.MustParseAddr("fd00:6a77:7761::2")}
	h := Config{ReadyPort: 80, ReadyAddrs: addrs}.Handler(dial, nil)
	// The page moves with its port.
	moved := Config{ReadyPort: 8080, ReadyAddrs: addrs}.Handler(dial, nil)
	for _, target := range []string{"198.18.0.2:80", "[fd00:6a77:7761::2]:80", "198.18.0.2:8080"} {
		h := h
		if strings.HasSuffix(target, ":8080") {
			h = moved
		}
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		peer, err := net.Dial("tcp", listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer peer.Close()
		conn, err := listener.Accept()
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		go h.ServeFlow(t.Context(), flowtest.NewFlow("tcp", netip.MustParseAddrPort(target), testClient, conn))
		peer.SetDeadline(time.Now().Add(10 * time.Second))
		fmt.Fprintf(peer, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", target)
		resp, err := nethttp.ReadResponse(bufio.NewReader(peer), nil)
		if err != nil {
			t.Fatalf("GET http://%s/: %v", target, err)
		}
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != nethttp.StatusOK || string(body) != "ready\n" {
			t.Fatalf("GET http://%s/ = %s %q, want 200 OK and the ready page", target, resp.Status, body)
		}
	}
	if got := dials.String(); got != "" {
		t.Errorf("the ready page dialled %q, want it served without any dial", got)
	}
}

func TestReadyURLs(t *testing.T) {
	addrs := []netip.Addr{netip.MustParseAddr("192.0.0.8"), netip.MustParseAddr("2001:2::8")}
	for port, want := range map[uint16][]string{
		0:    nil,
		80:   {"http://192.0.0.8/", "http://[2001:2::8]/"},
		8080: {"http://192.0.0.8:8080/", "http://[2001:2::8]:8080/"},
	} {
		if got := (Config{ReadyPort: port, ReadyAddrs: addrs}).ReadyURLs(); !slices.Equal(got, want) {
			t.Errorf("ReadyURLs at port %d = %q, want %q", port, got, want)
		}
	}
}

// testRepeated are addresses as a configuration may give them: one address twice, once IPv4-mapped, and two that no pattern can name.
var testRepeated = []netip.Addr{
	netip.MustParseAddr("198.18.0.1"),
	netip.MustParseAddr("::ffff:198.18.0.1"),
	{},
	netip.MustParseAddr("fe80::1%eth0"),
	netip.MustParseAddr("198.18.0.1"),
}

func TestHandlerTakesEachAddressOnce(t *testing.T) {
	testCaptureLog(t)
	var logged syncBuffer
	c := Config{Echo: testRepeated, ReadyPort: 80, ReadyAddrs: testRepeated, Logger: flowlog.LoggerFunc(func(v ...any) { fmt.Fprintln(&logged, v...) })}
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("Handler of addresses given twice, IPv4-mapped, invalid and with a zone panicked: %v", r)
		}
	}()
	h := c.Handler(refusedDial, refusedListen)
	want := `warning: not answering ICMP echo at "invalid IP": not an address without a zone
warning: not answering ICMP echo at "fe80::1%eth0": not an address without a zone
warning: not serving the ready page at "invalid IP": not an address without a zone
warning: not serving the ready page at "fe80::1%eth0": not an address without a zone
`
	if got := logged.String(); got != want {
		t.Errorf("Handler logged %q, want a warning for each address it skipped:\n%s", got, want)
	}

	// The address given three ways still answers its echo.
	conn, peer := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.ServeFlow(t.Context(), flowtest.NewFlow("icmp", netip.MustParseAddrPort("198.18.0.1:0"), netip.MustParseAddrPort("198.18.0.2:7"), conn))
	}()
	// Closing the client's end ends the flow, which is over, and logs nothing, once the test is.
	defer func() {
		peer.Close()
		<-done
	}()
	peer.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := peer.Write([]byte{8, 0, 0, 0, 0, 7, 0, 1, 'x'}); err != nil {
		t.Fatalf("echo request to an Echo address given three ways: %v", err)
	}
	reply := make([]byte, 64)
	n, err := peer.Read(reply)
	if want := []byte{0, 0, 0, 0, 0, 7, 0, 1, 'x'}; err != nil || !bytes.Equal(reply[:n], want) {
		t.Fatalf("echo request to an Echo address given three ways got % x, %v, want the echo reply % x", reply[:n], err, want)
	}

	if got, want := c.ReadyURLs(), []string{"http://198.18.0.1/"}; !slices.Equal(got, want) {
		t.Errorf("ReadyURLs = %q, want %q, the page's one address once", got, want)
	}
}

func TestHandlerWithoutReadyPortIgnoresReadyAddrs(t *testing.T) {
	var logged syncBuffer
	Config{ReadyAddrs: testRepeated, Logger: flowlog.LoggerFunc(func(v ...any) { fmt.Fprintln(&logged, v...) })}.Handler(refusedDial, refusedListen)
	if got := logged.String(); got != "" {
		t.Errorf("Handler without a ReadyPort logged %q, want nothing about ReadyAddrs it does not serve", got)
	}
}

func TestHandlerLogsWithItsLogger(t *testing.T) {
	global := testCaptureLog(t)
	var logged syncBuffer
	c := Config{Logger: flowlog.LoggerFunc(func(v ...any) { fmt.Fprintln(&logged, v...) })}
	conn, peer := net.Pipe()
	t.Cleanup(func() {
		conn.Close()
		peer.Close()
	})
	to := netip.MustParseAddrPort("192.0.2.9:443")
	c.Handler(refusedDial, refusedListen).ServeFlow(t.Context(), flowtest.NewFlow("tcp", to, testClient, conn))
	want := "198.18.0.1:4000 -> tcp 192.0.2.9:443\n198.18.0.1:4000 -> tcp 192.0.2.9:443: dial tcp 192.0.2.9:443: dial refused\n198.18.0.1:4000 -> tcp 192.0.2.9:443 rejected\n"
	if got := logged.String(); got != want {
		t.Errorf("Logger got %q, want the flow's line, its failed dial and its rejection:\n%s", got, want)
	}
	if got := global.String(); got != "" {
		t.Errorf("the log package got %q with a Logger set, want nothing", got)
	}
}

func TestHandlerServesItsReadyPage(t *testing.T) {
	testCaptureLog(t)
	page := nethttp.HandlerFunc(func(w nethttp.ResponseWriter, r *nethttp.Request) { io.WriteString(w, "custom "+r.URL.Path) })
	h := Config{ReadyPort: 80, ReadyAddrs: []netip.Addr{netip.MustParseAddr("198.18.0.2")}, ReadyPage: page}.Handler(refusedDial, nil)
	conn, peer := net.Pipe()
	t.Cleanup(func() {
		conn.Close()
		peer.Close()
	})
	go h.ServeFlow(t.Context(), flowtest.NewFlow("tcp", netip.MustParseAddrPort("198.18.0.2:80"), testClient, conn))
	peer.SetDeadline(time.Now().Add(10 * time.Second))
	go fmt.Fprint(peer, "GET /x HTTP/1.1\r\nHost: 198.18.0.2\r\nConnection: close\r\n\r\n")
	resp, err := nethttp.ReadResponse(bufio.NewReader(peer), nil)
	if err != nil {
		t.Fatalf("GET http://198.18.0.2/x: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "custom /x" {
		t.Errorf("GET http://198.18.0.2/x = %q, want the ReadyPage's %q", body, "custom /x")
	}
}

func TestHandlerWithSniffLogsTheDomain(t *testing.T) {
	var logged syncBuffer
	c := Config{Sniff: true, SniffTimeout: 5 * time.Second, Logger: flowlog.LoggerFunc(func(v ...any) { fmt.Fprintln(&logged, v...) })}
	conn, peer := net.Pipe()
	t.Cleanup(func() {
		conn.Close()
		peer.Close()
	})
	go io.WriteString(peer, "GET / HTTP/1.1\r\nHost: www.example.com\r\n\r\n")
	to := netip.MustParseAddrPort("192.0.2.9:80")
	c.Handler(refusedDial, refusedListen).ServeFlow(t.Context(), flowtest.NewFlow("tcp", to, testClient, conn))
	want := "198.18.0.1:4000 -> tcp 192.0.2.9:80 (www.example.com)\n" +
		"198.18.0.1:4000 -> tcp 192.0.2.9:80 (www.example.com): dial tcp 192.0.2.9:80: dial refused\n" +
		"198.18.0.1:4000 -> tcp 192.0.2.9:80 (www.example.com) rejected\n"
	if got := logged.String(); got != want {
		t.Errorf("logged %q, want the flow's lines with its domain:\n%s", got, want)
	}
	peer.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := peer.Read(make([]byte, 1)); err == nil {
		t.Error("the client's conn is open after the dial failed")
	}
}

func TestHandlerAnswersDNSThroughItsMiddleware(t *testing.T) {
	testCaptureLog(t)
	to := netip.MustParseAddrPort("192.0.2.53:53")
	session := flowtest.NewSession(testClient, to)
	query := []byte("\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01")
	session.Send(query, to)
	// A Middleware that answers every query itself with NXDOMAIN, so that the dial, which fails, is never made.
	nxdomain := func(dns.Resolver) dns.Resolver {
		return dns.ResolverFunc(func(_ context.Context, q *dns.Query) ([]byte, error) {
			return q.Reply(dnsmessage.RCodeNameError)
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go Config{DNSMiddleware: []dns.Middleware{nxdomain}}.Handler(refusedDial, refusedListen).ServeFlow(ctx, flowtest.NewFlow("udp", to, testClient, session))
	reply, from, ok := session.NextReply(5 * time.Second)
	if !ok {
		t.Fatal("got no reply 5s after the query, want the NXDOMAIN of the Middleware")
	}
	if from != to {
		t.Errorf("reply from %v, want %v", from, to)
	}
	var p dnsmessage.Parser
	if h, err := p.Start(reply); err != nil || h.ID != 0x1234 || h.RCode != dnsmessage.RCodeNameError {
		t.Errorf("reply ID %#x rcode %v (%v), want 0x1234 NXDOMAIN", h.ID, h.RCode, err)
	}
}

func TestHandlerWithDNSFilterAAAAAnswersAAAAWithoutAddresses(t *testing.T) {
	testCaptureLog(t)
	to := netip.MustParseAddrPort("192.0.2.53:53")
	session := flowtest.NewSession(testClient, to)
	query := []byte("\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x1c\x00\x01")
	session.Send(query, to)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	// The dial fails, so a reply comes from the filter alone.
	go Config{DNSFilterAAAA: true}.Handler(refusedDial, refusedListen).ServeFlow(ctx, flowtest.NewFlow("udp", to, testClient, session))
	reply, _, ok := session.NextReply(5 * time.Second)
	if !ok {
		t.Fatal("got no reply 5s after the AAAA query, want the empty answer of the filter")
	}
	var p dnsmessage.Parser
	h, err := p.Start(reply)
	if err != nil || h.ID != 0x1234 || h.RCode != dnsmessage.RCodeSuccess {
		t.Fatalf("reply ID %#x rcode %v (%v), want 0x1234 success", h.ID, h.RCode, err)
	}
	p.SkipAllQuestions()
	if answers, err := p.AllAnswers(); err != nil || len(answers) != 0 {
		t.Errorf("answers %v (%v), want none", answers, err)
	}
}

func TestHandlerRefusingAFamilyRefusesItsFlowsAtOnceButThoseToPort53(t *testing.T) {
	for _, tt := range []struct {
		name    string
		c       Config
		target  string
		refused bool
	}{
		{"IPv6 without IPv6", Config{RefuseIPv6: true}, "[2001:db8::1]:443", true},
		{"IPv6 without IPv6, sniffed", Config{RefuseIPv6: true, Sniff: true}, "[2001:db8::1]:443", true},
		{"IPv4 without IPv6", Config{RefuseIPv6: true}, "192.0.2.1:443", false},
		{"IPv4-mapped without IPv4", Config{RefuseIPv4: true}, "[::ffff:192.0.2.1]:443", true},
		{"IPv4 without IPv4", Config{RefuseIPv4: true}, "192.0.2.1:443", true},
		{"IPv6 without IPv4", Config{RefuseIPv4: true}, "[2001:db8::1]:443", false},
		{"IPv6 with both", Config{}, "[2001:db8::1]:443", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var logged syncBuffer
			c := tt.c
			c.Logger = flowlog.LoggerFunc(func(v ...any) { fmt.Fprintln(&logged, v...) })
			var dials int
			dial := func(context.Context, string, string) (net.Conn, error) {
				dials++
				return nil, errors.New("dial refused")
			}
			conn, peer := net.Pipe()
			defer peer.Close()
			f := flowtest.NewFlow("tcp", netip.MustParseAddrPort(tt.target), testClient, conn)
			c.Handler(dial, refusedListen).ServeFlow(t.Context(), f)
			if refused := dials == 0; refused != tt.refused || !f.Rejected() {
				t.Errorf("dialled %d times, rejected %v; want refused at once %v, and the flow rejected", dials, f.Rejected(), tt.refused)
			}
			if !strings.HasSuffix(logged.String(), " rejected\n") {
				t.Errorf("logged %q, want the flow logged as rejected", logged.String())
			}
		})
	}
}

func TestHandlerRefusingAFamilyServesItsDNSQueriesAsEver(t *testing.T) {
	to := netip.MustParseAddrPort("[2001:db8::53]:53")
	session := flowtest.NewSession(testClient, to)
	session.Send([]byte("\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x1c\x00\x01"), to)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	// The dial fails, so a reply comes from the filter alone.
	go Config{RefuseIPv6: true, DNSFilterAAAA: true, Logger: flowlog.LoggerFunc(func(...any) {})}.Handler(refusedDial, refusedListen).ServeFlow(ctx, flowtest.NewFlow("udp", to, testClient, session))
	if _, _, ok := session.NextReply(5 * time.Second); !ok {
		t.Fatal("got no reply 5s after the AAAA query to an IPv6 server, want the empty answer of the filter")
	}
}

func TestHandlerWrapsTheConnOfEachFlowItAccepts(t *testing.T) {
	var wrapped []net.Conn
	var mu sync.Mutex
	// The dial fails, so the DNS session is answered by the filter alone, and the TCP flow refused.
	c := Config{
		DNSFilterAAAA: true,
		Logger:        flowlog.LoggerFunc(func(...any) {}),
		WrapConn: func(_ netflow.Flow, conn net.Conn) net.Conn {
			mu.Lock()
			defer mu.Unlock()
			wrapped = append(wrapped, conn)
			return conn
		},
	}
	to := netip.MustParseAddrPort("192.0.2.53:53")
	session := flowtest.NewSession(testClient, to)
	session.Send([]byte("\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x1c\x00\x01"), to)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go c.Handler(refusedDial, refusedListen).ServeFlow(ctx, flowtest.NewFlow("udp", to, testClient, session))
	if _, _, ok := session.NextReply(5 * time.Second); !ok {
		t.Fatal("got no reply 5s after the query")
	}
	conn, peer := net.Pipe()
	defer peer.Close()
	refused := flowtest.NewFlow("tcp", netip.MustParseAddrPort("192.0.2.9:443"), testClient, conn)
	c.Handler(refusedDial, refusedListen).ServeFlow(t.Context(), refused)
	mu.Lock()
	defer mu.Unlock()
	if len(wrapped) != 1 {
		t.Errorf("wrapped %d conns, want the one of the accepted DNS session and none of the flow whose dial failed", len(wrapped))
	}
}

func TestRefuseFamiliesRejectsTheFlowsOfAFamilyKeptOutButThoseToPort53(t *testing.T) {
	for _, tt := range []struct {
		target         string
		noIPv4, noIPv6 bool
		refused        bool
	}{
		{"[2001:db8::1]:443", false, true, true},
		{"[2001:db8::1]:53", false, true, false},
		{"192.0.2.1:443", false, true, false},
		{"[::ffff:192.0.2.1]:443", true, false, true},
		{"192.0.2.1:53", true, false, false},
		{"[2001:db8::1]:443", true, false, false},
		{"[2001:db8::1]:443", false, false, false},
	} {
		served := false
		next := netflow.HandlerFunc(func(context.Context, netflow.Flow) { served = true })
		f := flowtest.NewFlow("udp", netip.MustParseAddrPort(tt.target), testClient, nil)
		RefuseFamilies(next, tt.noIPv4, tt.noIPv6).ServeFlow(t.Context(), f)
		if served == tt.refused || f.Rejected() != tt.refused {
			t.Errorf("%s without IPv4 %v, IPv6 %v: served %v, rejected %v; want refused %v", tt.target, tt.noIPv4, tt.noIPv6, served, f.Rejected(), tt.refused)
		}
	}
}
