package https

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/wzshiming/netflow/flowtest"
)

// testWait bounds every wait.
const testWait = 10 * time.Second

var (
	testClient = netip.MustParseAddrPort("10.0.0.2:40000")
	testTarget = netip.MustParseAddrPort("93.184.216.34:443")
)

// addressedConn is a conn with the addresses of its flow, as the conn a capture gives has.
type addressedConn struct{ net.Conn }

func (addressedConn) LocalAddr() net.Addr  { return net.TCPAddrFromAddrPort(testTarget) }
func (addressedConn) RemoteAddr() net.Addr { return net.TCPAddrFromAddrPort(testClient) }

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
	env := &testEnv{flow: flowtest.NewFlow(network, testTarget, testClient, addressedConn{served}), client: client, cancel: cancel, done: make(chan struct{})}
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

// testServer is a Handler, closed as the test ends, whose requests answer with what they were, and what makes the HTTP clients that trust its certificate.
type testServer struct {
	handler   *Handler
	transport *http.Transport
}

func newTestServer(t *testing.T) *testServer {
	t.Helper()
	// The test server only lends its certificate and a client trusting it.
	ts := httptest.NewUnstartedServer(nil)
	ts.EnableHTTP2 = true
	ts.StartTLS()
	t.Cleanup(ts.Close)
	h := &Handler{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintf(w, "%s %s tls=%t from %s to %v", r.Proto, r.URL.Path, r.TLS != nil && r.TLS.HandshakeComplete, r.RemoteAddr, r.Context().Value(http.LocalAddrContextKey))
		}),
		TLSConfig: &tls.Config{Certificates: ts.TLS.Certificates},
	}
	t.Cleanup(func() { h.Close() })
	return &testServer{handler: h, transport: ts.Client().Transport.(*http.Transport)}
}

// client returns an HTTP client whose connection is the flow of env, and its transport.
func (s *testServer) client(env *testEnv) (*http.Client, *http.Transport) {
	transport := s.transport.Clone()
	transport.DialContext = func(context.Context, string, string) (net.Conn, error) { return env.client, nil }
	return &http.Client{Transport: transport, Timeout: testWait}, transport
}

// get returns the body of the response to a GET of path.
func get(t *testing.T, client *http.Client, path string) string {
	t.Helper()
	resp, err := client.Get("https://example.com" + path)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

func TestServesTheRequestsOfAFlowAsHTTPSWithHTTP2(t *testing.T) {
	s := newTestServer(t)
	env := testServe(t, s.handler, "tcp")
	client, transport := s.client(env)
	for _, path := range []string{"/first", "/second"} {
		want := fmt.Sprintf("HTTP/2.0 %s tls=true from %v to %v", path, testClient, testTarget)
		if body := get(t, client, path); body != want {
			t.Fatalf("GET %s = %q, want %q", path, body, want)
		}
	}
	if !env.flow.Accepted() || env.flow.Rejected() {
		t.Fatalf("flow accepted %v and rejected %v, want accepted", env.flow.Accepted(), env.flow.Rejected())
	}
	transport.CloseIdleConnections()
	env.wait(t, "the client closing its TLS connection")
}

// A client that asks for no HTTP/2 is served HTTP/1.1.
func TestServesHTTP1ToAClientWithoutHTTP2(t *testing.T) {
	s := newTestServer(t)
	env := testServe(t, s.handler, "tcp")
	client, transport := s.client(env)
	transport.ForceAttemptHTTP2 = false
	transport.TLSClientConfig.NextProtos = nil
	transport.Protocols = new(http.Protocols)
	transport.Protocols.SetHTTP1(true)
	want := fmt.Sprintf("HTTP/1.1 /plain tls=true from %v to %v", testClient, testTarget)
	if body := get(t, client, "/plain"); body != want {
		t.Fatalf("GET /plain = %q, want %q", body, want)
	}
}

// A Handler whose TLSConfig has no certificate, or that has no TLSConfig, serves nothing: its flows are rejected, not kept waiting.
func TestWithoutCertificateRejectsTheFlows(t *testing.T) {
	for name, h := range map[string]*Handler{"empty TLSConfig": {TLSConfig: &tls.Config{}}, "nil TLSConfig": {}} {
		t.Run(name, func(t *testing.T) {
			defer h.Close()
			for range 2 {
				env := testServe(t, h, "tcp")
				env.wait(t, "the server failing to serve")
				if env.flow.Accepted() {
					t.Fatal("flow accepted by a Handler without a certificate")
				}
			}
		})
	}
}

// A client that speaks no TLS gets no request served.
func TestServesNoRequestWithoutTLS(t *testing.T) {
	s := newTestServer(t)
	served := make(chan struct{}, 1)
	s.handler.Handler = http.HandlerFunc(func(http.ResponseWriter, *http.Request) { served <- struct{}{} })
	env := testServe(t, s.handler, "tcp")
	if _, err := io.WriteString(env.client, "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	// The server answers the plain request with an error of its own and closes the connection.
	io.Copy(io.Discard, env.client)
	env.wait(t, "the server closing a connection without TLS")
	select {
	case <-served:
		t.Fatal("a request without TLS was served")
	default:
	}
}

func TestRejectsOtherNetworks(t *testing.T) {
	s := newTestServer(t)
	for _, network := range []string{"udp", "icmp"} {
		env := testServe(t, s.handler, network)
		env.wait(t, "serving a flow of another network")
		if !env.flow.Rejected() || env.flow.Accepted() {
			t.Errorf("%s flow rejected %v and accepted %v, want rejected and never accepted", network, env.flow.Rejected(), env.flow.Accepted())
		}
	}
}

func TestEndsAFlowWithItsContext(t *testing.T) {
	s := newTestServer(t)
	env := testServe(t, s.handler, "tcp")
	client, _ := s.client(env)
	get(t, client, "/")
	env.cancel()
	env.wait(t, "its ctx ending")
	if _, err := client.Get("https://example.com/"); err == nil {
		t.Fatal("request served on the conn after its flow's ctx ended, want it closed")
	}
}

func TestCloseClosesTheFlowsServedAndRejectsThoseThatFollow(t *testing.T) {
	s := newTestServer(t)
	env := testServe(t, s.handler, "tcp")
	client, _ := s.client(env)
	get(t, client, "/")
	if err := s.handler.Close(); err != nil {
		t.Fatalf("Close = %v", err)
	}
	env.wait(t, "Close")
	if _, err := client.Get("https://example.com/"); err == nil {
		t.Fatal("request served on the conn of a flow after Close, want it closed")
	}
	late := testServe(t, s.handler, "tcp")
	late.wait(t, "serving a flow after Close")
	if !late.flow.Rejected() || late.flow.Accepted() {
		t.Fatalf("flow after Close rejected %v and accepted %v, want rejected and never accepted", late.flow.Rejected(), late.flow.Accepted())
	}
	if err := s.handler.Close(); err != nil {
		t.Fatalf("a second Close = %v", err)
	}
}

// Close of a Handler that served no flow has those that follow rejected all the same.
func TestCloseBeforeAnyFlowRejectsTheFlows(t *testing.T) {
	s := newTestServer(t)
	if err := s.handler.Close(); err != nil {
		t.Fatalf("Close = %v", err)
	}
	env := testServe(t, s.handler, "tcp")
	env.wait(t, "serving a flow after Close")
	if !env.flow.Rejected() || env.flow.Accepted() {
		t.Fatalf("flow after Close rejected %v and accepted %v, want rejected and never accepted", env.flow.Rejected(), env.flow.Accepted())
	}
}
