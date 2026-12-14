package sniff

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/capture"
	"github.com/wzshiming/netflow/flowtest"
	"github.com/wzshiming/netflow/handler/tcp"
	"github.com/wzshiming/netflow/internal/datagram"
)

const testWait = 10 * time.Second

var (
	testClient = netip.MustParseAddrPort("10.0.0.2:40000")
	testTarget = netip.MustParseAddrPort("93.184.216.34:443")
)

// served is what the inner handler was served.
type served struct {
	domain   string
	protocol Protocol
	flow     netflow.Flow
	conn     net.Conn
}

// testServe serves h, whose Handler is set to one that sends what it is served on the returned channel and then calls then, a tcp flow over a pipe, and returns the client's end of the pipe.
func testServe(t *testing.T, h *Handler, then func(s served)) (net.Conn, <-chan served, <-chan struct{}) {
	t.Helper()
	got := make(chan served, 1)
	h.Handler = netflow.HandlerFunc(func(ctx context.Context, f netflow.Flow) {
		s := served{domain: netflow.Domain(ctx), protocol: ProtocolOf(ctx), flow: f}
		conn, err := netflow.Accept(f)
		if err != nil {
			t.Errorf("Accept of the sniffed flow: %v", err)
		}
		s.conn = conn
		got <- s
		if then != nil {
			then(s)
		}
	})
	conn, client := net.Pipe()
	client.SetDeadline(time.Now().Add(testWait))
	t.Cleanup(func() { client.Close() })
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.ServeFlow(t.Context(), flowtest.NewFlow("tcp", testTarget, testClient, conn))
	}()
	t.Cleanup(func() {
		select {
		case <-done:
		case <-time.After(testWait):
			t.Errorf("ServeFlow did not return")
		}
	})
	return client, got, done
}

func receive(t *testing.T, got <-chan served) served {
	t.Helper()
	select {
	case s := <-got:
		return s
	case <-time.After(testWait):
		t.Fatal("the inner handler was not served")
		return served{}
	}
}

func TestHandlerFindsTheServerNameAndReplaysTheHandshake(t *testing.T) {
	ts := httptest.NewUnstartedServer(nil)
	ts.StartTLS()
	defer ts.Close()
	client, got, _ := testServe(t, &Handler{}, func(s served) {
		conn := tls.Server(s.conn, &tls.Config{Certificates: ts.TLS.Certificates})
		if err := conn.Handshake(); err != nil {
			t.Errorf("server handshake on the replayed conn: %v", err)
			return
		}
		io.WriteString(conn, "hello")
		conn.Close()
	})
	conn := tls.Client(client, &tls.Config{ServerName: "WWW.Example.COM", InsecureSkipVerify: true})
	go func() {
		if b, err := io.ReadAll(conn); err != nil || string(b) != "hello" {
			t.Errorf("client read %q, %v; want hello", b, err)
		}
	}()
	s := receive(t, got)
	if s.domain != "www.example.com" || s.protocol != TLS {
		t.Errorf("domain %q, protocol %q; want www.example.com, %q", s.domain, s.protocol, TLS)
	}
	if s.flow.Network() != "tcp" || s.flow.Target() != testTarget || s.flow.Client() != testClient {
		t.Errorf("served flow %s %v from %v, want that of the flow taken", s.flow.Network(), s.flow.Target(), s.flow.Client())
	}
}

func TestHandlerFindsTheHTTPHost(t *testing.T) {
	for _, tt := range []struct{ request, want string }{
		{"GET / HTTP/1.1\r\nHost: Example.com:8080\r\nAccept: */*\r\n\r\n", "example.com"},
		{"POST /x HTTP/1.1\r\nUser-Agent: t\r\nhost:  example.org\r\nContent-Length: 0\r\n\r\n", "example.org"},
		{"GET / HTTP/1.1\r\nHost: 10.0.0.1\r\n\r\n", ""},
		{"GET / HTTP/1.1\r\nHost: [::1]:80\r\n\r\n", ""},
		{"GET / HTTP/1.1\r\nAccept: */*\r\n\r\n", ""},
	} {
		client, got, _ := testServe(t, &Handler{}, func(s served) {
			req, err := http.ReadRequest(bufio.NewReader(s.conn))
			if err != nil {
				t.Errorf("reading the replayed request: %v", err)
				return
			}
			io.WriteString(s.conn, req.Method)
			s.conn.Close()
		})
		go io.WriteString(client, tt.request)
		s := receive(t, got)
		if s.domain != tt.want {
			t.Errorf("domain of %q = %q, want %q", tt.request, s.domain, tt.want)
		}
		if b, _ := io.ReadAll(client); !strings.HasPrefix(tt.request, string(b)+" ") {
			t.Errorf("the request %q read back as method %q", tt.request, b)
		}
	}
}

func TestHandlerServesAServerFirstProtocolAfterTimeout(t *testing.T) {
	start := time.Now()
	client, got, _ := testServe(t, &Handler{Timeout: 50 * time.Millisecond}, func(s served) {
		io.WriteString(s.conn, "SSH-2.0-test\r\n")
		line, _ := bufio.NewReader(s.conn).ReadString('\n')
		io.WriteString(s.conn, line)
	})
	s := receive(t, got)
	if s.domain != "" {
		t.Errorf("domain %q, want none", s.domain)
	}
	if elapsed := time.Since(start); elapsed < 50*time.Millisecond {
		t.Errorf("served after %v, want the timeout waited", elapsed)
	}
	r := bufio.NewReader(client)
	if line, err := r.ReadString('\n'); err != nil || line != "SSH-2.0-test\r\n" {
		t.Fatalf("banner %q, %v", line, err)
	}
	io.WriteString(client, "SSH-2.0-client\r\n")
	if line, err := r.ReadString('\n'); err != nil || line != "SSH-2.0-client\r\n" {
		t.Errorf("echo %q, %v; want the conn readable after the timeout", line, err)
	}
}

func TestHandlerServesAnotherProtocolAtOnce(t *testing.T) {
	client, got, _ := testServe(t, &Handler{Timeout: testWait}, func(s served) {
		b := make([]byte, 3)
		io.ReadFull(s.conn, b)
		s.conn.Write(b)
	})
	go client.Write([]byte{0, 1, 2})
	s := receive(t, got)
	if s.domain != "" {
		t.Errorf("domain %q, want none", s.domain)
	}
	b := make([]byte, 3)
	if _, err := io.ReadFull(client, b); err != nil || !bytes.Equal(b, []byte{0, 1, 2}) {
		t.Errorf("echo %v, %v", b, err)
	}
}

func TestHandlerReplaysTheEndOfAClientThatClosedEarly(t *testing.T) {
	client, got, _ := testServe(t, &Handler{Timeout: testWait}, func(s served) {
		b, err := io.ReadAll(s.conn)
		if string(b) != "GET / HT" || err != nil {
			t.Errorf("read %q, %v; want the bytes sent and EOF", b, err)
		}
	})
	io.WriteString(client, "GET / HT")
	client.Close()
	receive(t, got)
}

func TestHandlerRejectOfTheSniffedFlowClosesTheConn(t *testing.T) {
	h := &Handler{Timeout: testWait}
	var inner netflow.Flow
	h.Handler = netflow.HandlerFunc(func(_ context.Context, f netflow.Flow) {
		inner = f
		f.Reject()
	})
	conn, client := net.Pipe()
	defer client.Close()
	client.SetDeadline(time.Now().Add(testWait))
	go io.WriteString(client, "GET / HTTP/1.1\r\nHost: a.com\r\n\r\n")
	h.ServeFlow(t.Context(), flowtest.NewFlow("tcp", testTarget, testClient, conn))
	if _, err := netflow.Accept(inner); err == nil {
		t.Error("Accept after Reject succeeded")
	}
	if _, err := client.Read(make([]byte, 1)); err == nil {
		t.Error("the client's conn is open after the Reject")
	}
}

func TestHandlerEndsTheSniffWithItsCtx(t *testing.T) {
	h := &Handler{Timeout: testWait, Handler: netflow.HandlerFunc(func(context.Context, netflow.Flow) {
		t.Error("the inner handler was served after the ctx ended")
	})}
	conn, client := net.Pipe()
	defer client.Close()
	ctx, cancel := context.WithCancel(t.Context())
	time.AfterFunc(20*time.Millisecond, cancel)
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.ServeFlow(ctx, flowtest.NewFlow("tcp", testTarget, testClient, conn))
	}()
	select {
	case <-done:
	case <-time.After(testWait):
		t.Fatal("ServeFlow did not return as its ctx ended")
	}
}

func TestHandlerPassesOtherNetworksOn(t *testing.T) {
	var got netflow.Flow
	h := &Handler{Handler: netflow.HandlerFunc(func(_ context.Context, f netflow.Flow) { got = f })}
	f := flowtest.NewFlow("icmp", testTarget, testClient, nil)
	h.ServeFlow(t.Context(), f)
	if got != f || f.Accepted() || f.Rejected() {
		t.Errorf("icmp flow served as %v, accepted %v, rejected %v; want it passed on unanswered", got, f.Accepted(), f.Rejected())
	}
}

func TestHandlerWithoutHandlerRejects(t *testing.T) {
	f := flowtest.NewFlow("tcp", testTarget, testClient, nil)
	(&Handler{}).ServeFlow(t.Context(), f)
	if !f.Rejected() {
		t.Error("flow not rejected")
	}
}

// TestHandlerRelaysOverTCP relays a sniffed flow of a TCP socket with the tcp handler, which copies it as a socket.
func TestHandlerRelaysOverTCP(t *testing.T) {
	target, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	go func() {
		c, err := target.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		io.Copy(c, c)
	}()
	front, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer front.Close()
	client, err := net.Dial("tcp", front.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	client.SetDeadline(time.Now().Add(testWait))
	conn, err := front.Accept()
	if err != nil {
		t.Fatal(err)
	}
	var domain string
	h := &Handler{Handler: &tcp.Handler{DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
		domain = netflow.Domain(ctx)
		return net.Dial(network, target.Addr().String())
	}}}
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.ServeFlow(t.Context(), flowtest.NewFlow("tcp", testTarget, testClient, conn))
	}()
	request := "GET / HTTP/1.1\r\nHost: relay.example\r\n\r\n"
	io.WriteString(client, request)
	payload := bytes.Repeat([]byte("0123456789"), 100_000)
	go func() {
		client.Write(payload)
		client.(*net.TCPConn).CloseWrite()
	}()
	b, err := io.ReadAll(client)
	if err != nil || string(b) != request+string(payload) {
		t.Errorf("echoed %d bytes, %v; want the %d sent", len(b), err, len(request)+len(payload))
	}
	<-done
	if domain != "relay.example" {
		t.Errorf("dialled for domain %q, want relay.example", domain)
	}
}

func TestHandlerTellsTheProtocol(t *testing.T) {
	for _, tt := range []struct {
		name  string
		first []byte
		want  Protocol
	}{
		{"http", []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"), HTTP},
		{"http2", []byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"), HTTP2},
		{"ssh", []byte("SSH-2.0-OpenSSH_9.6\r\n"), SSH},
		{"socks4", []byte{4, 1, 0, 80, 93, 184, 216, 34, 0}, SOCKS4},
		{"socks5", []byte{5, 1, 0}, SOCKS5},
		{"other", []byte("hello\n"), Unknown},
	} {
		t.Run(tt.name, func(t *testing.T) {
			client, got, _ := testServe(t, &Handler{Timeout: 50 * time.Millisecond}, func(s served) { s.conn.Close() })
			go client.Write(tt.first)
			if s := receive(t, got); s.protocol != tt.want {
				t.Errorf("protocol %q, want %q", s.protocol, tt.want)
			}
		})
	}
	t.Run("nothing sent", func(t *testing.T) {
		_, got, _ := testServe(t, &Handler{Timeout: 10 * time.Millisecond}, func(s served) { s.conn.Close() })
		if s := receive(t, got); s.protocol != Unknown {
			t.Errorf("protocol %q, want %q", s.protocol, Unknown)
		}
	})
}

func TestReplayWaitsForTheSessionOnceItsDatagramsAreRead(t *testing.T) {
	s := capture.NewSession(4)
	target := netip.MustParseAddrPort("192.0.2.1:443")
	pc := &capture.PacketConn{Session: s, Target: target}
	c := &replayPacketConn{UDPConn: pc, queued: []recorded{{[]byte("a"), net.UDPAddrFromAddrPort(target)}}, wait: datagram.Waiter(pc)}
	if err := c.WaitRead(); err != nil {
		t.Fatalf("WaitRead with a datagram to replay = %v", err)
	}
	c.ReadFrom(make([]byte, 8))
	s.SetReadDeadline(time.Now().Add(10 * time.Millisecond))
	if err := c.WaitRead(); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("WaitRead of an idle session past its deadline = %v, want os.ErrDeadlineExceeded", err)
	}
	if err := (&replayPacketConn{UDPConn: pc}).WaitRead(); !errors.Is(err, errors.ErrUnsupported) {
		t.Fatalf("WaitRead of a session that cannot wait = %v, want errors.ErrUnsupported", err)
	}
}

func TestHandlerPassesAFlowSniffedAlreadyOn(t *testing.T) {
	const timeout = 200 * time.Millisecond
	got := make(chan Protocol, 1)
	inner := &Handler{Timeout: timeout, Handler: netflow.HandlerFunc(func(ctx context.Context, f netflow.Flow) {
		got <- ProtocolOf(ctx)
		conn, err := netflow.Accept(f)
		if err != nil {
			t.Errorf("Accept of the sniffed flow: %v", err)
			return
		}
		io.WriteString(conn, "220 smtp.example ESMTP\r\n")
		conn.Close()
	})}
	// Another Handler sniffs the flow first, as one for the rules does
	// before that of the relay.
	outer := &Handler{Timeout: timeout, Handler: inner}
	conn, client := net.Pipe()
	client.SetDeadline(time.Now().Add(testWait))
	defer client.Close()
	start := time.Now()
	go outer.ServeFlow(t.Context(), flowtest.NewFlow("tcp", testTarget, testClient, conn))
	line, err := bufio.NewReader(client).ReadString('\n')
	elapsed := time.Since(start)
	if err != nil || line != "220 smtp.example ESMTP\r\n" {
		t.Fatalf("banner %q, %v", line, err)
	}
	if p := <-got; p != Unknown {
		t.Errorf("protocol %q, want %q", p, Unknown)
	}
	if elapsed >= 2*timeout {
		t.Errorf("served after %v, want the timeout of %v waited once", elapsed, timeout)
	}
}

// noDeadlineConn is a conn that refuses a read deadline.
type noDeadlineConn struct{ net.Conn }

func (noDeadlineConn) SetReadDeadline(time.Time) error { return errors.ErrUnsupported }

func TestHandlerServesAConnThatRefusesADeadline(t *testing.T) {
	got := make(chan struct{}, 1)
	h := &Handler{Timeout: testWait, Handler: netflow.HandlerFunc(func(context.Context, netflow.Flow) {
		got <- struct{}{}
	})}
	conn, client := net.Pipe()
	defer client.Close()
	h.ServeFlow(t.Context(), flowtest.NewFlow("tcp", testTarget, testClient, noDeadlineConn{conn}))
	select {
	case <-got:
	default:
		t.Error("the flow of a conn that refuses a deadline was not served")
	}
}
