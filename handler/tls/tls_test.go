package tls

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/flowtest"
	"github.com/wzshiming/netflow/handler/tcp"
)

// testWait bounds every wait.
const testWait = 10 * time.Second

var (
	testClient = netip.MustParseAddrPort("10.0.0.2:40000")
	testTarget = netip.MustParseAddrPort("93.184.216.34:853")
)

// testConfigs returns the config of a server and that of a client trusting its certificate, which names example.com.
func testConfigs(t *testing.T) (server, client *tls.Config) {
	t.Helper()
	// The test server only lends its certificate.
	ts := httptest.NewUnstartedServer(nil)
	ts.StartTLS()
	t.Cleanup(ts.Close)
	roots := x509.NewCertPool()
	roots.AddCert(ts.Certificate())
	return &tls.Config{Certificates: ts.TLS.Certificates, NextProtos: []string{"echo"}}, &tls.Config{RootCAs: roots, ServerName: "example.com", NextProtos: []string{"echo"}}
}

// testEnv is a Handler serving one flow: client is the client's end of its conn.
type testEnv struct {
	flow   *flowtest.Flow
	client net.Conn
	cancel context.CancelFunc
	done   chan struct{}
}

// testServe serves h a flow of network from testClient to testTarget until the test ends.
func testServe(t *testing.T, h *Handler, network string) *testEnv {
	t.Helper()
	served, client := net.Pipe()
	t.Cleanup(func() { client.Close() })
	client.SetDeadline(time.Now().Add(testWait))
	ctx, cancel := context.WithCancel(context.Background())
	env := &testEnv{flow: flowtest.NewFlow(network, testTarget, testClient, served), client: client, cancel: cancel, done: make(chan struct{})}
	go func() {
		defer close(env.done)
		h.ServeFlow(ctx, env.flow)
	}()
	t.Cleanup(func() {
		cancel()
		env.wait(t, "its ctx ending")
	})
	return env
}

// wait fails t unless ServeFlow returns within testWait.
func (env *testEnv) wait(t *testing.T, why string) {
	t.Helper()
	select {
	case <-env.done:
	case <-time.After(testWait):
		t.Fatalf("ServeFlow did not return within %v of %s", testWait, why)
	}
}

// handshake returns the client's TLS connection on the flow of env, its handshake complete.
func (env *testEnv) handshake(t *testing.T, config *tls.Config) *tls.Conn {
	t.Helper()
	conn := tls.Client(env.client, config)
	if err := conn.Handshake(); err != nil {
		t.Fatalf("handshake of the client: %v", err)
	}
	return conn
}

// roundTrip fails t unless a line written to conn is read back from r.
func roundTrip(t *testing.T, conn net.Conn, r *bufio.Reader, line string) {
	t.Helper()
	if _, err := io.WriteString(conn, line+"\n"); err != nil {
		t.Fatal(err)
	}
	got, err := r.ReadString('\n')
	if err != nil || got != line+"\n" {
		t.Fatalf("read %q, %v, want %q", got, err, line+"\n")
	}
}

// called returns a handler that tells of each call, and the channel it tells on.
func called() (netflow.Handler, chan struct{}) {
	calls := make(chan struct{}, 1)
	return netflow.HandlerFunc(func(context.Context, netflow.Flow) { calls <- struct{}{} }), calls
}

func TestServesTheFlowOfATLSConnectionWithItsHandler(t *testing.T) {
	serverConfig, clientConfig := testConfigs(t)
	type seen struct {
		network        string
		target, client netip.AddrPort
		state          tls.ConnectionState
		isTLS          bool
	}
	flows := make(chan seen, 1)
	h := &Handler{Config: serverConfig, Handler: netflow.HandlerFunc(func(ctx context.Context, f netflow.Flow) {
		conn, err := netflow.Accept(f)
		if err != nil {
			t.Errorf("Accept = %v", err)
			return
		}
		s := seen{network: f.Network(), target: f.Target(), client: f.Client()}
		if tlsConn, ok := conn.(*tls.Conn); ok {
			s.isTLS, s.state = true, tlsConn.ConnectionState()
		}
		flows <- s
		io.Copy(conn, conn)
	})}
	env := testServe(t, h, "tcp")
	conn := env.handshake(t, clientConfig)
	r := bufio.NewReader(conn)
	roundTrip(t, conn, r, "hello")
	roundTrip(t, conn, r, "again")

	s := <-flows
	if s.network != "tcp" || s.target != testTarget || s.client != testClient {
		t.Errorf("flow served = %s from %v to %v, want tcp from %v to %v", s.network, s.client, s.target, testClient, testTarget)
	}
	if !s.isTLS || !s.state.HandshakeComplete || s.state.ServerName != "example.com" || s.state.NegotiatedProtocol != "echo" {
		t.Errorf("conn served: a *tls.Conn %v, handshake complete %v, server name %q, protocol %q; want one after its handshake, for example.com and echo", s.isTLS, s.state.HandshakeComplete, s.state.ServerName, s.state.NegotiatedProtocol)
	}
	if !env.flow.Accepted() || env.flow.Rejected() {
		t.Errorf("flow accepted %v and rejected %v, want accepted", env.flow.Accepted(), env.flow.Rejected())
	}

	// The client ending the connection ends the flow.
	conn.Close()
	env.wait(t, "the client closing its connection")
}

// With a handler of handler/tcp, what the client sends over TLS reaches the target in the clear, half-closes passed on.
func TestRelaysTheBytesOfATLSConnectionInTheClearWithATCPHandler(t *testing.T) {
	serverConfig, clientConfig := testConfigs(t)
	// The target: a server on the loopback that answers once it read all the client sends.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	queries := make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(testWait))
		query, _ := io.ReadAll(conn)
		queries <- string(query)
		io.WriteString(conn, "answer\n")
	}()
	var d net.Dialer
	h := &Handler{Config: serverConfig, Handler: &tcp.Handler{
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			if address != testTarget.String() || netflow.ClientAddr(ctx).String() != testClient.String() {
				return nil, fmt.Errorf("dial of %s for %v, want %v for %v", address, netflow.ClientAddr(ctx), testTarget, testClient)
			}
			return d.DialContext(ctx, network, ln.Addr().String())
		},
		HalfCloseTimeout: testWait,
	}}
	env := testServe(t, h, "tcp")
	conn := env.handshake(t, clientConfig)

	if _, err := io.WriteString(conn, "query\n"); err != nil {
		t.Fatal(err)
	}
	if err := conn.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	answer, err := io.ReadAll(conn)
	if err != nil || string(answer) != "answer\n" {
		t.Fatalf("client read %q, %v, want %q", answer, err, "answer\n")
	}
	if query := <-queries; query != "query\n" {
		t.Fatalf("target read %q, want %q in the clear and then the end of the client's side", query, "query\n")
	}
	env.wait(t, "both directions ending")
}

func TestClosesAFlowWhoseHandshakeFailsWithoutCallingItsHandler(t *testing.T) {
	serverConfig, clientConfig := testConfigs(t)
	next, calls := called()
	h := &Handler{Config: serverConfig, Handler: next}

	t.Run("not TLS", func(t *testing.T) {
		env := testServe(t, h, "tcp")
		go io.WriteString(env.client, "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
		env.wait(t, "a client that speaks no TLS")
		// The server answers what is no handshake with an alert, and closes.
		if _, err := io.Copy(io.Discard, env.client); err != nil {
			t.Fatalf("read of the client = %v, want the end of a conn closed", err)
		}
	})
	t.Run("certificate not trusted", func(t *testing.T) {
		env := testServe(t, h, "tcp")
		config := clientConfig.Clone()
		config.RootCAs = x509.NewCertPool()
		if err := tls.Client(env.client, config).Handshake(); err == nil {
			t.Fatal("handshake of a client that trusts no certificate succeeded")
		}
		env.client.Close()
		env.wait(t, "a client refusing the certificate")
	})
	select {
	case <-calls:
		t.Fatal("Handler called for a flow whose handshake failed")
	default:
	}
}

func TestClosesAFlowWhoseHandshakeTakesLongerThanHandshakeTimeout(t *testing.T) {
	serverConfig, _ := testConfigs(t)
	next, calls := called()
	env := testServe(t, &Handler{Config: serverConfig, Handler: next, HandshakeTimeout: 50 * time.Millisecond}, "tcp")
	// The client sends nothing.
	env.wait(t, "HandshakeTimeout passing")
	if _, err := env.client.Read(make([]byte, 1)); err == nil {
		t.Fatal("read from the conn after HandshakeTimeout, want it closed")
	}
	select {
	case <-calls:
		t.Fatal("Handler called for a flow without a handshake")
	default:
	}
}

func TestEndsAHandshakeWithItsContext(t *testing.T) {
	serverConfig, _ := testConfigs(t)
	next, _ := called()
	env := testServe(t, &Handler{Config: serverConfig, Handler: next}, "tcp")
	env.cancel()
	env.wait(t, "its ctx ending")
	if _, err := env.client.Read(make([]byte, 1)); err == nil {
		t.Fatal("read from the conn after its flow's ctx ended, want it closed")
	}
}

// The ctx of the flow is that of the Handler's: it does not end with the handshake.
func TestServesItsHandlerWithTheContextOfTheFlow(t *testing.T) {
	serverConfig, clientConfig := testConfigs(t)
	ended := make(chan error, 1)
	h := &Handler{Config: serverConfig, HandshakeTimeout: testWait, Handler: netflow.HandlerFunc(func(ctx context.Context, f netflow.Flow) {
		conn, err := netflow.Accept(f)
		if err != nil {
			return
		}
		// A byte from the client tells the ctx outlived the handshake.
		if _, err := conn.Read(make([]byte, 1)); err != nil {
			ended <- err
			return
		}
		ended <- ctx.Err()
		<-ctx.Done()
	})}
	env := testServe(t, h, "tcp")
	conn := env.handshake(t, clientConfig)
	if _, err := conn.Write([]byte{0}); err != nil {
		t.Fatal(err)
	}
	if err := <-ended; err != nil {
		t.Fatalf("ctx of the Handler after the handshake: %v, want it to last", err)
	}
	// The client reads the end of the connection, which is written as it is closed.
	go io.Copy(io.Discard, conn)
	env.cancel()
	env.wait(t, "its ctx ending")
}

// The flow of a Handler is accepted already: its Reject closes the TLS connection, and it is accepted once.
func TestFlowOfATLSConnectionIsAnsweredOnce(t *testing.T) {
	serverConfig, clientConfig := testConfigs(t)

	t.Run("Reject", func(t *testing.T) {
		accepts := make(chan error, 1)
		h := &Handler{Config: serverConfig, Handler: netflow.HandlerFunc(func(_ context.Context, f netflow.Flow) {
			f.Reject()
			f.Reject()
			_, err := netflow.Accept(f)
			accepts <- err
		})}
		env := testServe(t, h, "tcp")
		conn := env.handshake(t, clientConfig)
		if _, err := conn.Read(make([]byte, 1)); err != io.EOF {
			t.Fatalf("read of a client whose flow was rejected = %v, want io.EOF of a connection closed", err)
		}
		if err := <-accepts; err == nil {
			t.Fatal("Accept after Reject returned no error")
		}
		env.wait(t, "its Handler rejecting the flow")
	})
	t.Run("Accept", func(t *testing.T) {
		accepts := make(chan error, 1)
		h := &Handler{Config: serverConfig, Handler: netflow.HandlerFunc(func(_ context.Context, f netflow.Flow) {
			conn, err := netflow.Accept(f)
			if err != nil {
				accepts <- fmt.Errorf("first Accept: %v", err)
				return
			}
			if _, err := netflow.Accept(f); err == nil {
				accepts <- fmt.Errorf("second Accept returned no error")
				return
			}
			// After Accept, Reject does nothing: the conn still carries bytes.
			f.Reject()
			_, err = io.WriteString(conn, "open\n")
			accepts <- err
			// The conn left open is closed once the Handler returns.
		})}
		env := testServe(t, h, "tcp")
		conn := env.handshake(t, clientConfig)
		line, err := io.ReadAll(conn)
		if err != nil || string(line) != "open\n" {
			t.Fatalf("client read %q, %v, want %q and then the conn closed", line, err, "open\n")
		}
		if err := <-accepts; err != nil {
			t.Fatal(err)
		}
		env.wait(t, "its Handler returning")
	})
}

func TestRejectsOtherNetworks(t *testing.T) {
	serverConfig, _ := testConfigs(t)
	next, calls := called()
	h := &Handler{Config: serverConfig, Handler: next}
	for _, network := range []string{"udp", "icmp"} {
		env := testServe(t, h, network)
		env.wait(t, "serving a flow of another network")
		if !env.flow.Rejected() || env.flow.Accepted() {
			t.Errorf("%s flow rejected %v and accepted %v, want rejected and never accepted", network, env.flow.Rejected(), env.flow.Accepted())
		}
	}
	select {
	case <-calls:
		t.Fatal("Handler called for a flow of another network")
	default:
	}
}

func TestRejectsEveryFlowWithoutConfigOrHandler(t *testing.T) {
	serverConfig, _ := testConfigs(t)
	next, _ := called()
	for name, h := range map[string]*Handler{"zero": {}, "no Config": {Handler: next}, "no Handler": {Config: serverConfig}} {
		env := testServe(t, h, "tcp")
		env.wait(t, "serving a flow with a Handler that has "+name)
		if !env.flow.Rejected() || env.flow.Accepted() {
			t.Errorf("%s: flow rejected %v and accepted %v, want rejected and never accepted", name, env.flow.Rejected(), env.flow.Accepted())
		}
	}
}
