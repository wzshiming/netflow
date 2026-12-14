package http

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

// tlsServer is a Handler with a TLSConfig, closed as the test ends, whose requests answer with what they were, and what makes the HTTP clients that trust its certificate.
type tlsServer struct {
	handler   *Handler
	transport *http.Transport
}

func newTLSServer(t *testing.T) *tlsServer {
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
	return &tlsServer{handler: h, transport: ts.Client().Transport.(*http.Transport)}
}

// client returns an HTTP client whose connection is the flow of env, and its transport.
func (s *tlsServer) client(env *testEnv) (*http.Client, *http.Transport) {
	transport := s.transport.Clone()
	transport.DialContext = func(context.Context, string, string) (net.Conn, error) { return env.client, nil }
	return &http.Client{Transport: transport, Timeout: testWait}, transport
}

// getTLS returns the body of the response to an HTTPS GET of path.
func getTLS(t *testing.T, client *http.Client, path string) string {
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

func TestTLSServesTheRequestsOfAFlowAsHTTPSWithHTTP2(t *testing.T) {
	s := newTLSServer(t)
	env := testServe(t, s.handler, "tcp")
	client, transport := s.client(env)
	for _, path := range []string{"/first", "/second"} {
		want := fmt.Sprintf("HTTP/2.0 %s tls=true from %v to %v", path, testClient, testTarget)
		if body := getTLS(t, client, path); body != want {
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
func TestTLSServesHTTP1ToAClientWithoutHTTP2(t *testing.T) {
	s := newTLSServer(t)
	env := testServe(t, s.handler, "tcp")
	client, transport := s.client(env)
	transport.ForceAttemptHTTP2 = false
	transport.TLSClientConfig.NextProtos = nil
	transport.Protocols = new(http.Protocols)
	transport.Protocols.SetHTTP1(true)
	want := fmt.Sprintf("HTTP/1.1 /plain tls=true from %v to %v", testClient, testTarget)
	if body := getTLS(t, client, "/plain"); body != want {
		t.Fatalf("GET /plain = %q, want %q", body, want)
	}
}

// A Handler whose TLSConfig has no certificate serves nothing: its flows are rejected, not kept waiting.
func TestTLSWithoutCertificateRejectsTheFlows(t *testing.T) {
	for name, h := range map[string]*Handler{"empty TLSConfig": {TLSConfig: &tls.Config{}}} {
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
func TestTLSServesNoRequestWithoutTLS(t *testing.T) {
	s := newTLSServer(t)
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

func TestTLSEndsAFlowWithItsContext(t *testing.T) {
	s := newTLSServer(t)
	env := testServe(t, s.handler, "tcp")
	client, _ := s.client(env)
	getTLS(t, client, "/")
	env.cancel()
	env.wait(t, "its ctx ending")
	if _, err := client.Get("https://example.com/"); err == nil {
		t.Fatal("request served on the conn after its flow's ctx ended, want it closed")
	}
}

func TestTLSCloseClosesTheFlowsServedAndRejectsThoseThatFollow(t *testing.T) {
	s := newTLSServer(t)
	env := testServe(t, s.handler, "tcp")
	client, _ := s.client(env)
	getTLS(t, client, "/")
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
