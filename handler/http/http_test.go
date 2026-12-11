package http

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/wzshiming/netflow/flowtest"
)

// testWait bounds every wait.
const testWait = 10 * time.Second

var (
	testClient = netip.MustParseAddrPort("10.0.0.2:40000")
	testTarget = netip.MustParseAddrPort("93.184.216.34:80")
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
	env := &testEnv{flow: flowtest.NewFlow(network, testClient, testTarget, addressedConn{served}), client: client, cancel: cancel, done: make(chan struct{})}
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

// get sends a GET of path on the flow's conn and returns the status and body of the response.
func (env *testEnv) get(t *testing.T, r *bufio.Reader, path string) (int, string) {
	t.Helper()
	if _, err := fmt.Fprintf(env.client, "GET %s HTTP/1.1\r\nHost: example.com\r\n\r\n", path); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(r, nil)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, string(body)
}

// testHandler returns a Handler, closed as the test ends, whose requests answer with what they were: path, client and target.
func testHandler(t *testing.T) *Handler {
	t.Helper()
	h := &Handler{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "%s %s from %s to %v", r.Proto, r.URL.Path, r.RemoteAddr, r.Context().Value(http.LocalAddrContextKey))
	})}
	t.Cleanup(func() { h.Close() })
	return h
}

func TestServesTheRequestsOfAFlowWithItsHandler(t *testing.T) {
	env := testServe(t, testHandler(t), "tcp")
	r := bufio.NewReader(env.client)
	for _, path := range []string{"/first", "/second"} {
		want := fmt.Sprintf("HTTP/1.1 %s from %v to %v", path, testClient, testTarget)
		if status, body := env.get(t, r, path); status != http.StatusOK || body != want {
			t.Fatalf("GET %s = %d %q, want 200 %q", path, status, body, want)
		}
	}
	if !env.flow.Accepted() || env.flow.Rejected() {
		t.Fatalf("flow accepted %v and rejected %v, want accepted", env.flow.Accepted(), env.flow.Rejected())
	}
	env.client.Close()
	env.wait(t, "the client closing its connection")
}

// A Handler serves any number of flows at once, each on its own connection.
func TestServesFlowsAtOnce(t *testing.T) {
	h := testHandler(t)
	first, second := testServe(t, h, "tcp"), testServe(t, h, "tcp")
	for _, env := range []*testEnv{second, first} {
		if status, _ := env.get(t, bufio.NewReader(env.client), "/"); status != http.StatusOK {
			t.Fatalf("GET / = %d, want 200", status)
		}
	}
}

var registerDefault sync.Once

func TestNilHandlerServesWithDefaultServeMux(t *testing.T) {
	const path = "/netflow-handler-http-test"
	// A pattern is registered on the default mux once, however often the test runs.
	registerDefault.Do(func() {
		http.HandleFunc(path, func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "default") })
	})
	h := &Handler{}
	defer h.Close()
	env := testServe(t, h, "tcp")
	r := bufio.NewReader(env.client)
	if status, body := env.get(t, r, path); status != http.StatusOK || body != "default" {
		t.Fatalf("GET %s = %d %q, want 200 %q from http.DefaultServeMux", path, status, body, "default")
	}
	if status, _ := env.get(t, r, "/netflow-handler-http-test-not-registered"); status != http.StatusNotFound {
		t.Fatalf("GET of a path not registered = %d, want 404 from http.DefaultServeMux", status)
	}
}

func TestTLSConfigServesHTTPSWithHTTP2(t *testing.T) {
	// The test server only lends its certificate and a client trusting it.
	ts := httptest.NewUnstartedServer(nil)
	ts.EnableHTTP2 = true
	ts.StartTLS()
	defer ts.Close()

	h := &Handler{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintf(w, "%s %s tls=%t", r.Proto, r.URL.Path, r.TLS != nil && r.TLS.HandshakeComplete)
		}),
		TLSConfig: &tls.Config{Certificates: ts.TLS.Certificates},
	}
	defer h.Close()
	env := testServe(t, h, "tcp")
	transport := ts.Client().Transport.(*http.Transport).Clone()
	transport.DialContext = func(context.Context, string, string) (net.Conn, error) { return env.client, nil }
	resp, err := (&http.Client{Transport: transport, Timeout: testWait}).Get("https://example.com/secure")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if want := "HTTP/2.0 /secure tls=true"; string(body) != want {
		t.Fatalf("body = %q, want %q", body, want)
	}
	transport.CloseIdleConnections()
	env.wait(t, "the client closing its TLS connection")
}

// A TLSConfig without a certificate serves nothing: its flows are rejected, not kept waiting.
func TestTLSConfigWithoutCertificateRejectsTheFlows(t *testing.T) {
	h := &Handler{TLSConfig: &tls.Config{}}
	defer h.Close()
	for range 2 {
		env := testServe(t, h, "tcp")
		env.wait(t, "the server failing to serve")
		if env.flow.Accepted() {
			t.Fatal("flow accepted by a Handler whose TLSConfig has no certificate")
		}
	}
}

func TestRejectsOtherNetworks(t *testing.T) {
	h := testHandler(t)
	for _, network := range []string{"udp", "icmp"} {
		env := testServe(t, h, network)
		env.wait(t, "serving a flow of another network")
		if !env.flow.Rejected() || env.flow.Accepted() {
			t.Errorf("%s flow rejected %v and accepted %v, want rejected and never accepted", network, env.flow.Rejected(), env.flow.Accepted())
		}
	}
}

func TestEndsAFlowWithItsContext(t *testing.T) {
	env := testServe(t, testHandler(t), "tcp")
	r := bufio.NewReader(env.client)
	if status, _ := env.get(t, r, "/"); status != http.StatusOK {
		t.Fatalf("GET / = %d, want 200", status)
	}
	env.cancel()
	env.wait(t, "its ctx ending")
	if _, err := r.ReadByte(); err == nil {
		t.Fatal("read from the conn after its flow's ctx ended, want it closed")
	}
}

func TestCloseClosesTheFlowsServedAndRejectsThoseThatFollow(t *testing.T) {
	h := testHandler(t)
	env := testServe(t, h, "tcp")
	r := bufio.NewReader(env.client)
	if status, _ := env.get(t, r, "/"); status != http.StatusOK {
		t.Fatalf("GET / = %d, want 200", status)
	}
	if err := h.Close(); err != nil {
		t.Fatalf("Close = %v", err)
	}
	env.wait(t, "Close")
	if _, err := r.ReadByte(); err == nil {
		t.Fatal("read from the conn of a flow after Close, want it closed")
	}
	late := testServe(t, h, "tcp")
	late.wait(t, "serving a flow after Close")
	if !late.flow.Rejected() || late.flow.Accepted() {
		t.Fatalf("flow after Close rejected %v and accepted %v, want rejected and never accepted", late.flow.Rejected(), late.flow.Accepted())
	}
	if err := h.Close(); err != nil {
		t.Fatalf("a second Close = %v", err)
	}
}

// Close of a Handler that served no flow has those that follow rejected all the same.
func TestCloseBeforeAnyFlowRejectsTheFlows(t *testing.T) {
	h := &Handler{}
	if err := h.Close(); err != nil {
		t.Fatalf("Close = %v", err)
	}
	env := testServe(t, h, "tcp")
	env.wait(t, "serving a flow after Close")
	if !env.flow.Rejected() || env.flow.Accepted() {
		t.Fatalf("flow after Close rejected %v and accepted %v, want rejected and never accepted", env.flow.Rejected(), env.flow.Accepted())
	}
}
