package flowlog

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/flowtest"
	"github.com/wzshiming/netflow/internal/connwrap"
)

// testClient is the source of the flows served.
var testClient = netip.MustParseAddrPort("198.18.0.1:4000")

// testLogger returns a logger without date and time, and what it writes.
func testLogger() (*syncBuffer, *log.Logger) {
	captured := &syncBuffer{}
	return captured, log.New(captured, "", 0)
}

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

type failingListener struct{ err error }

func (l failingListener) ListenPacket(context.Context, string, string) (net.PacketConn, error) {
	return nil, l.err
}

func TestListenPacketLogsItsFailure(t *testing.T) {
	captured, logger := testLogger()
	listenErr := errors.New("listen refused")
	listen := ListenPacket(failingListener{listenErr}.ListenPacket, logger)
	ctx := netflow.WithClientAddr(context.Background(), &net.UDPAddr{IP: net.IPv4(198, 18, 0, 1), Port: 4000})
	if pc, err := listen(ctx, "udp4", ":0"); !errors.Is(err, listenErr) {
		t.Fatalf("ListenPacket = %v, %v; want the listener's error", pc, err)
	}
	if got, want := captured.String(), "198.18.0.1:4000 -> udp4 :0: listen refused\n"; got != want {
		t.Errorf("logged %q, want the one line %q", got, want)
	}
}

type closeWriteConn struct {
	net.Conn
	closedWrite bool
}

func (c *closeWriteConn) CloseWrite() error {
	c.closedWrite = true
	return nil
}

func TestLogConnPassesCloseWriteToTheInnerConn(t *testing.T) {
	inner := &closeWriteConn{}
	cw, ok := any(&logConn{Conn: connwrap.Conn{Conn: inner}}).(interface{ CloseWrite() error })
	if !ok {
		t.Fatal("*logConn does not expose CloseWrite")
	}
	if err := cw.CloseWrite(); err != nil || !inner.closedWrite {
		t.Errorf("CloseWrite = %v, inner closed write %t; want nil, true", err, inner.closedWrite)
	}
}

func TestLogConnCloseWriteIsUnsupportedWithoutTheInnerOne(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	cw, ok := any(&logConn{Conn: connwrap.Conn{Conn: a}}).(interface{ CloseWrite() error })
	if !ok {
		t.Fatal("*logConn does not expose CloseWrite")
	}
	if err := cw.CloseWrite(); !errors.Is(err, errors.ErrUnsupported) {
		t.Errorf("CloseWrite = %v, want errors.ErrUnsupported", err)
	}
}

// durations stands for the time a flow lasted, which no test fixes.
var durations = regexp.MustCompile(` in \S+\n`)

func TestHandlerLogsATCPFlowAndTheBytesItCarried(t *testing.T) {
	captured, logger := testLogger()
	conn, peer := net.Pipe()
	t.Cleanup(func() {
		conn.Close()
		peer.Close()
	})
	go func() {
		peer.Write([]byte("hello"))
		io.Copy(io.Discard, peer)
	}()
	served := flowtest.NewFlow("tcp", netip.MustParseAddrPort("192.0.2.9:443"), testClient, conn)
	Handler(netflow.HandlerFunc(func(_ context.Context, f netflow.Flow) {
		c, err := netflow.Accept(f)
		if err != nil {
			t.Errorf("Accept: %v", err)
			return
		}
		if _, err := io.ReadFull(c, make([]byte, 5)); err != nil {
			t.Errorf("read the client's bytes: %v", err)
		}
		if _, err := c.Write([]byte("reply to it")); err != nil {
			t.Errorf("write to the client: %v", err)
		}
	}), logger).ServeFlow(t.Context(), served)
	want := "198.18.0.1:4000 -> tcp 192.0.2.9:443\n198.18.0.1:4000 -> tcp 192.0.2.9:443 closed: read 11, written 5 bytes in T\n"
	if got := durations.ReplaceAllString(captured.String(), " in T\n"); got != want {
		t.Errorf("logged %q, want %q", got, want)
	}
}

func TestHandlerLogsAFlowLeftUnacceptedAsRejected(t *testing.T) {
	for name, serve := range map[string]func(netflow.Flow){
		"rejected":   func(f netflow.Flow) { f.Reject() },
		"unanswered": func(netflow.Flow) {},
	} {
		t.Run(name, func(t *testing.T) {
			captured, logger := testLogger()
			served := flowtest.NewFlow("icmp", netip.MustParseAddrPort("192.0.2.9:0"), netip.MustParseAddrPort("198.18.0.2:7"), nil)
			Handler(netflow.HandlerFunc(func(_ context.Context, f netflow.Flow) { serve(f) }), logger).ServeFlow(t.Context(), served)
			want := "198.18.0.2 -> icmp 192.0.2.9\n198.18.0.2 -> icmp 192.0.2.9 rejected\n"
			if got := captured.String(); got != want {
				t.Errorf("logged %q, want %q", got, want)
			}
		})
	}
}

func TestHandlerLogsHowAFlowWasRefused(t *testing.T) {
	for _, tt := range []struct {
		network string
		refuse  func(netflow.Flow)
		want    string
	}{
		{"tcp", func(f netflow.Flow) { f.(netflow.TCPFlow).Drop() }, "dropped"},
		{"udp", func(f netflow.Flow) { f.(netflow.UDPFlow).RejectICMP(netflow.Unreachable(netflow.PortUnreachable)) }, "unreachable (port)"},
		{"tcp", func(f netflow.Flow) { f.(netflow.TCPFlow).Drop(); f.Reject() }, "dropped"},
	} {
		t.Run(tt.want, func(t *testing.T) {
			captured, logger := testLogger()
			served := flowtest.NewFlow(tt.network, netip.MustParseAddrPort("192.0.2.9:443"), testClient, nil)
			Handler(netflow.HandlerFunc(func(_ context.Context, f netflow.Flow) { tt.refuse(f) }), logger).ServeFlow(t.Context(), served)
			want := "198.18.0.1:4000 -> " + tt.network + " 192.0.2.9:443\n198.18.0.1:4000 -> " + tt.network + " 192.0.2.9:443 " + tt.want + "\n"
			if got := captured.String(); got != want {
				t.Errorf("logged %q, want %q", got, want)
			}
			if !served.Rejected() {
				t.Error("the flow was not refused")
			}
		})
	}
}

func TestHandlerPassesARefusalOnToTheFlow(t *testing.T) {
	_, logger := testLogger()
	served := flowtest.NewFlow("udp", netip.MustParseAddrPort("192.0.2.9:443"), testClient, nil)
	Handler(netflow.RejectICMPHandler(netflow.Unreachable(netflow.HostUnreachable)), logger).ServeFlow(t.Context(), served)
	if e, ok := served.ICMPError(); !ok || e != netflow.Unreachable(netflow.HostUnreachable) {
		t.Fatalf("ICMPError() = %v, %v; want unreachable (host), true", e, ok)
	}
	served = flowtest.NewFlow("tcp", netip.MustParseAddrPort("192.0.2.9:443"), testClient, nil)
	Handler(netflow.DropHandler(), logger).ServeFlow(t.Context(), served)
	if !served.Dropped() {
		t.Fatal("the flow was not dropped")
	}
}

func TestHandlerLogsEachFurtherTargetOfAUDPSessionOnce(t *testing.T) {
	captured, logger := testLogger()
	first, second := netip.MustParseAddrPort("192.0.2.9:5000"), netip.MustParseAddrPort("192.0.2.10:6000")
	session := flowtest.NewSession(testClient, first)
	for _, target := range []netip.AddrPort{first, second, first, second} {
		session.Send([]byte("datagram"), target)
	}
	served := flowtest.NewFlow("udp", first, testClient, session)
	Handler(netflow.HandlerFunc(func(_ context.Context, f netflow.Flow) {
		c, err := netflow.Accept(f)
		if err != nil {
			t.Errorf("Accept: %v", err)
			return
		}
		pc, ok := c.(net.PacketConn)
		if !ok {
			t.Errorf("the accepted conn of a udp flow is a %T, want a net.PacketConn", c)
			return
		}
		buf := make([]byte, 64)
		for range 4 {
			if _, _, err := pc.ReadFrom(buf); err != nil {
				t.Errorf("ReadFrom: %v", err)
			}
		}
		if _, err := pc.WriteTo([]byte("reply"), net.UDPAddrFromAddrPort(second)); err != nil {
			t.Errorf("WriteTo: %v", err)
		}
	}), logger).ServeFlow(t.Context(), served)
	want := "198.18.0.1:4000 -> udp 192.0.2.9:5000\n198.18.0.1:4000 -> udp 192.0.2.10:6000\n198.18.0.1:4000 -> udp 192.0.2.9:5000 closed: read 5, written 32 bytes in T\n"
	if got := durations.ReplaceAllString(captured.String(), " in T\n"); got != want {
		t.Errorf("logged %q, want one line per new target and the session's bytes:\n%s", got, want)
	}
}

// testReadTargets serves a UDP session of testClient, whose flow's target is first, with a handler that reads the datagrams the client sends to targets, and returns what was logged but the flow's own lines.
func testReadTargets(t *testing.T, first netip.AddrPort, targets []netip.AddrPort) string {
	t.Helper()
	captured, logger := testLogger()
	session := flowtest.NewSession(testClient, first)
	for _, target := range targets {
		session.Send([]byte("datagram"), target)
	}
	var logged string
	Handler(netflow.HandlerFunc(func(_ context.Context, f netflow.Flow) {
		c, err := netflow.Accept(f)
		if err != nil {
			t.Errorf("Accept: %v", err)
			return
		}
		started := len(captured.String())
		buf := make([]byte, 64)
		for range targets {
			if _, _, err := c.(net.PacketConn).ReadFrom(buf); err != nil {
				t.Errorf("ReadFrom: %v", err)
			}
		}
		logged = captured.String()[started:]
	}), logger).ServeFlow(t.Context(), flowtest.NewFlow("udp", first, testClient, session))
	return logged
}

func TestHandlerTakesAnIPv4MappedTargetOfAUDPSessionForItsIPv4One(t *testing.T) {
	plain, mapped := netip.MustParseAddrPort("192.0.2.9:5000"), netip.MustParseAddrPort("[::ffff:192.0.2.9]:5000")
	for _, first := range []netip.AddrPort{plain, mapped} {
		if logged := testReadTargets(t, first, []netip.AddrPort{plain, mapped}); logged != "" {
			t.Errorf("a session to %v whose client sends to %v and %v logged %q, want no further target", first, plain, mapped, logged)
		}
	}
}

func TestHandlerForgetsTheTargetsOfAUDPSessionBeyondMaxSeen(t *testing.T) {
	first := netip.MustParseAddrPort("192.0.2.9:5000")
	// The flow's own target and maxSeen-1 more are remembered; one more has them forgotten, and the first logged at its next datagram.
	var targets []netip.AddrPort
	for i := range maxSeen {
		targets = append(targets, netip.AddrPortFrom(netip.MustParseAddr("198.51.100.1"), uint16(1+i)))
	}
	targets = append(targets, first, first)
	want := ""
	for _, target := range targets[:maxSeen+1] {
		want += testClient.String() + " -> udp " + target.String() + "\n"
	}
	if logged := testReadTargets(t, first, targets); logged != want {
		t.Errorf("a session to %d further targets and then twice to its first logged %d lines, want the %d of each target and one of the first", maxSeen, strings.Count(logged, "\n"), maxSeen+1)
	}
}

func TestDialContextLogsAFailedDial(t *testing.T) {
	captured, logger := testLogger()
	refused := errors.New("dial refused")
	dial := DialContext((&net.Dialer{Control: func(string, string, syscall.RawConn) error { return refused }}).DialContext, logger)
	ctx := netflow.WithClientAddr(context.Background(), &net.TCPAddr{IP: net.IPv4(198, 18, 0, 1), Port: 4000})
	if conn, err := dial(ctx, "tcp", "192.0.2.9:443"); !errors.Is(err, refused) {
		t.Fatalf("DialContext = %v, %v; want the dialer's error", conn, err)
	}
	if got, want := captured.String(), "198.18.0.1:4000 -> tcp 192.0.2.9:443: dial tcp 192.0.2.9:443: dial refused\n"; got != want {
		t.Errorf("logged %q, want the one line %q", got, want)
	}
}

// TestHandlerCountsTheBytesOfACopy checks that the bytes a handler copies with io.Copy, which goes through ReadFrom and WriteTo, are counted as those it reads and writes, and that the conn is passed on with RelayConn.
func TestHandlerCountsTheBytesOfACopy(t *testing.T) {
	captured, logger := testLogger()
	accepted, client := tcpPair(t)
	target, peer := tcpPair(t)
	go func() {
		client.Write([]byte("hello"))
		client.CloseWrite()
		io.Copy(io.Discard, client)
	}()
	go func() {
		peer.Write([]byte("reply to it"))
		peer.CloseWrite()
		io.Copy(io.Discard, peer)
	}()
	served := flowtest.NewFlow("tcp", netip.MustParseAddrPort("192.0.2.9:443"), testClient, accepted)
	Handler(netflow.HandlerFunc(func(_ context.Context, f netflow.Flow) {
		c, err := netflow.Accept(f)
		if err != nil {
			t.Errorf("Accept: %v", err)
			return
		}
		// A relay follows RelayConn down to the socket, through the wrapper of each conn on the way.
		inner := c
		for range 4 {
			relayed, ok := inner.(interface{ RelayConn() net.Conn })
			if !ok || inner == accepted {
				break
			}
			inner = relayed.RelayConn()
		}
		if inner != accepted {
			t.Errorf("the conn of the flow does not pass the accepted conn on with RelayConn")
		}
		if n, err := io.Copy(target, c); n != 5 || err != nil {
			t.Errorf("copied %d bytes from the client, %v; want 5", n, err)
		}
		if n, err := io.Copy(c, target); n != 11 || err != nil {
			t.Errorf("copied %d bytes to the client, %v; want 11", n, err)
		}
	}), logger).ServeFlow(t.Context(), served)
	want := "198.18.0.1:4000 -> tcp 192.0.2.9:443\n198.18.0.1:4000 -> tcp 192.0.2.9:443 closed: read 11, written 5 bytes in T\n"
	if got := durations.ReplaceAllString(captured.String(), " in T\n"); got != want {
		t.Errorf("logged %q, want %q", got, want)
	}
}

// tcpPair returns both ends of a loopback TCP connection.
func tcpPair(t *testing.T) (*net.TCPConn, *net.TCPConn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	p, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		c.Close()
		p.Close()
	})
	return c.(*net.TCPConn), p.(*net.TCPConn)
}

// benchSession is the conn of a UDP session whose client sends the same datagram to the same target for ever.
type benchSession struct {
	net.Conn
	target *net.UDPAddr
}

func (s benchSession) ReadFrom(b []byte) (int, net.Addr, error)  { return 64, s.target, nil }
func (s benchSession) WriteTo(b []byte, _ net.Addr) (int, error) { return len(b), nil }

// BenchmarkLogPacketConnReadFrom reads the datagrams of a UDP session being logged, all to the target of its first.
func BenchmarkLogPacketConnReadFrom(b *testing.B) {
	target := netip.MustParseAddrPort("192.0.2.9:5000")
	served := flowtest.NewFlow("udp", target, testClient, benchSession{target: net.UDPAddrFromAddrPort(target)})
	Handler(netflow.HandlerFunc(func(_ context.Context, f netflow.Flow) {
		c, err := netflow.Accept(f)
		if err != nil {
			b.Fatal(err)
		}
		pc := c.(net.PacketConn)
		buf := make([]byte, 64)
		b.ReportAllocs()
		b.ResetTimer()
		for range b.N {
			pc.ReadFrom(buf)
		}
		b.StopTimer()
	}), log.New(io.Discard, "", 0)).ServeFlow(b.Context(), served)
}

// A nil dial and a nil listen are those of the zero net.Dialer and net.ListenConfig, whose failures are logged as any other.
func TestNilDialAndListenAreThoseOfTheStandardLibrary(t *testing.T) {
	captured, logger := testLogger()
	dial, listen := DialContext(nil, logger), ListenPacket(nil, logger)
	pc, err := listen(t.Context(), "udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("the function of ListenPacket(nil) = %v", err)
	}
	pc.Close()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	conn, err := dial(t.Context(), "tcp4", ln.Addr().String())
	if err != nil {
		t.Fatalf("the function of DialContext(nil) = %v", err)
	}
	conn.Close()
	if got := captured.String(); got != "" {
		t.Fatalf("logged %q for a dial and a listen that succeeded, want nothing", got)
	}
	if _, err := dial(t.Context(), "bogus", "127.0.0.1:1"); err == nil {
		t.Fatal("DialContext of network bogus succeeded")
	}
	if got := captured.String(); !strings.Contains(got, "bogus 127.0.0.1:1") {
		t.Fatalf("logged %q for the failed dial, want a line naming bogus 127.0.0.1:1", got)
	}
}

func TestHandlerLogsToALoggerOfAnyKind(t *testing.T) {
	var lines []string
	logger := LoggerFunc(func(v ...any) {
		if len(v) != 1 {
			t.Errorf("Println with %d values %q, want the line alone", len(v), v)
		}
		lines = append(lines, fmt.Sprint(v...))
	})
	f := flowtest.NewFlow("icmp", netip.MustParseAddrPort("192.0.2.9:0"), netip.MustParseAddrPort("198.18.0.2:7"), nil)
	Handler(netflow.RejectHandler(), logger).ServeFlow(t.Context(), f)
	want := []string{"198.18.0.2 -> icmp 192.0.2.9", "198.18.0.2 -> icmp 192.0.2.9 rejected"}
	if !slices.Equal(lines, want) {
		t.Errorf("logged %q, want %q", lines, want)
	}
}

func TestANilLoggerIsTheDefaultOne(t *testing.T) {
	var captured bytes.Buffer
	defer func(w io.Writer, flags int) {
		log.SetOutput(w)
		log.SetFlags(flags)
	}(log.Writer(), log.Flags())
	log.SetOutput(&captured)
	log.SetFlags(0)
	for _, logger := range []Logger{nil, (*log.Logger)(nil)} {
		captured.Reset()
		f := flowtest.NewFlow("icmp", netip.MustParseAddrPort("192.0.2.9:0"), netip.MustParseAddrPort("198.18.0.2:7"), nil)
		Handler(netflow.RejectHandler(), logger).ServeFlow(t.Context(), f)
		if want := "198.18.0.2 -> icmp 192.0.2.9 rejected\n"; !strings.HasSuffix(captured.String(), want) {
			t.Errorf("Handler with logger %#v logged %q to log.Default, want it to end in %q", logger, captured.String(), want)
		}
	}
}

func TestOrDefault(t *testing.T) {
	for _, logger := range []Logger{nil, (*log.Logger)(nil)} {
		if got := OrDefault(logger); got != log.Default() {
			t.Errorf("OrDefault(%#v) = %v, want log.Default()", logger, got)
		}
	}
	l := log.New(io.Discard, "", 0)
	if got := OrDefault(l); got != l {
		t.Errorf("OrDefault(l) = %v, want l", got)
	}
}

func TestHandlerLogsTheDomain(t *testing.T) {
	captured, logger := testLogger()
	served := flowtest.NewFlow("tcp", netip.MustParseAddrPort("192.0.2.9:443"), testClient, nil)
	ctx := netflow.WithDomain(t.Context(), "example.com")
	Handler(netflow.RejectHandler(), logger).ServeFlow(ctx, served)
	want := "198.18.0.1:4000 -> tcp 192.0.2.9:443 (example.com)\n198.18.0.1:4000 -> tcp 192.0.2.9:443 (example.com) rejected\n"
	if got := captured.String(); got != want {
		t.Errorf("logged %q, want %q", got, want)
	}
}

func TestDialContextLogsTheDomainOfAFailedDial(t *testing.T) {
	captured, logger := testLogger()
	refused := errors.New("dial refused")
	dial := DialContext(func(context.Context, string, string) (net.Conn, error) { return nil, refused }, logger)
	ctx := netflow.WithClientAddr(context.Background(), &net.TCPAddr{IP: net.IPv4(198, 18, 0, 1), Port: 4000})
	ctx = netflow.WithDomain(ctx, "example.com")
	dial(ctx, "tcp", "192.0.2.9:443")
	if got, want := captured.String(), "198.18.0.1:4000 -> tcp 192.0.2.9:443 (example.com): dial refused\n"; got != want {
		t.Errorf("logged %q, want %q", got, want)
	}
}
