package relay

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"flag"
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

	"github.com/wzshiming/netflow/flowtest"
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
	return testServeLogged(t, dnsServers, flowtest.NewFlow("udp", testClient, to, session), until)
}

// testServeLogged serves f with the handler of the space-separated DNS servers of dnsServers, through dial and listen functions that all fail, until it logged until, and returns what it logged once ServeFlow returned.
func testServeLogged(t *testing.T, dnsServers string, f *flowtest.Flow, until string) string {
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
	logged := testServeLogged(t, "", flowtest.NewFlow("tcp", testClient, to, conn), " rejected\n")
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
	logged := testServeLogged(t, "203.0.113.5:5353", flowtest.NewFlow("tcp", testClient, target, flowConn{conn, target}), testDialTarget)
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
		served := flowtest.NewFlow("icmp", netip.MustParseAddrPort("198.18.0.1:7"), netip.MustParseAddrPort("192.0.2.9:0"), conn)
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
	served := flowtest.NewFlow("icmp", netip.MustParseAddrPort("198.18.0.2:7"), netip.MustParseAddrPort("198.18.0.1:0"), conn)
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
		go h.ServeFlow(t.Context(), flowtest.NewFlow("tcp", testClient, netip.MustParseAddrPort(target), conn))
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

func TestRegisterFlags(t *testing.T) {
	parse := func(icmp bool, args ...string) (Config, error) {
		c := Config{ICMP: icmp}
		fs := flag.NewFlagSet("test", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		c.RegisterFlags(fs)
		return c, fs.Parse(args)
	}
	c, err := parse(false)
	if err != nil || c.ReadyPort != 80 || !c.ResetOnChange || c.DNS != nil {
		t.Fatalf("defaults = %+v, %v; want ReadyPort 80, ResetOnChange and no DNS", c, err)
	}
	c, err = parse(true, "-dns=192.0.2.53:53", "-dns=[2001:db8::53]:5353", "-ready-port=0", "-reset-on-change=false", "-udp-idle=5s", "-icmp-idle=2s")
	if err != nil || !slices.Equal(c.DNS, []string{"192.0.2.53:53", "[2001:db8::53]:5353"}) || c.ReadyPort != 0 || c.ResetOnChange || c.UDPIdle != 5*time.Second || c.ICMPIdle != 2*time.Second {
		t.Fatalf("parsed %+v, %v", c, err)
	}
	for _, value := range []string{"1.1.1.1", "1.1.1.1:", ":53", "1.1.1.1:domain", "1.1.1.1:70000"} {
		if _, err := parse(false, "-dns="+value); err == nil {
			t.Errorf("-dns=%s accepted", value)
		}
	}
	for _, value := range []string{"-1", "65536", "x"} {
		if _, err := parse(false, "-ready-port="+value); err == nil {
			t.Errorf("-ready-port=%s accepted", value)
		}
	}
	if _, err := parse(false, "-icmp-idle=1s"); err == nil {
		t.Error("-icmp-idle defined without ICMP")
	}
}

func TestPrefixListDefaultsUntilAFlagSetsIt(t *testing.T) {
	defaults := []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::/8")}
	for _, tc := range []struct {
		name   string
		values []string
		want   string
	}{
		{"unset keeps the defaults", nil, "127.0.0.0/8,::/8"},
		{"a value replaces them", []string{"10.0.0.0/8"}, "10.0.0.0/8"},
		{"default adds them to others", []string{"default", "10.0.0.0/8"}, "127.0.0.0/8,::/8,10.0.0.0/8"},
		{"a comma-separated list", []string{"10.0.0.0/8, fd00::/8,default"}, "10.0.0.0/8,fd00::/8,127.0.0.0/8,::/8"},
		{"an address is a prefix of its own", []string{"10.0.0.1,fd00::1"}, "10.0.0.1/32,fd00::1/128"},
		{"an empty value alone leaves none", []string{""}, ""},
		{"an empty value adds nothing", []string{"", "10.0.0.0/8"}, "10.0.0.0/8"},
	} {
		p := NewPrefixList(defaults)
		for _, v := range tc.values {
			if err := p.Set(v); err != nil {
				t.Fatalf("%s: Set(%q) = %v", tc.name, v, err)
			}
		}
		if got := p.String(); got != tc.want {
			t.Errorf("%s: after Set %q the list is %q, want %q", tc.name, tc.values, got, tc.want)
		}
	}
	for _, v := range []string{"10.0.0.0/33", "example.com"} {
		if err := NewPrefixList(nil).Set(v); err == nil {
			t.Errorf("Set(%q) = nil, want an error", v)
		}
	}
	var unset *PrefixList
	if unset.String() != "" {
		t.Error("String of a nil list is not empty")
	}
}
