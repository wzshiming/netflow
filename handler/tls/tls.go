// Package tls provides a [netflow.Handler] that serves TCP flows as TLS
// connections: it answers the handshake of the client, as the server, and has
// another handler serve what the connection carries.
//
// Register a [Handler] on a [netflow.ServeMux] for the "tcp" network; the
// package registers nothing itself. This one relays what its clients send over
// TLS to the targets they dialled, in the clear:
//
//	mux.Handle("tcp", ":853", &tls.Handler{Config: config, Handler: &tcp.Handler{DialContext: dial}})
//
// The Handler of package handler/https serves the flows as HTTPS, with a
// handler of net/http.
package tls

import (
	"context"
	"crypto/tls"
	"net"
	"time"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/capture"
	"github.com/wzshiming/netflow/internal/connwrap"
	"github.com/wzshiming/netflow/internal/positive"
)

var _ netflow.Handler = (*Handler)(nil)

// A Handler serves a TCP flow as a TLS connection: it accepts the flow,
// answers the handshake of the client as a TLS server configured by Config,
// and then has Handler serve the flow. It rejects the flows of other networks,
// and every flow while Config or Handler is nil.
//
// The flow Handler is served has the network, target and client of the flow
// taken. [netflow.Accept] returns the TLS connection, a [*tls.Conn] whose
// handshake is complete, and its AcceptTCP returns it as a [netflow.TCPConn]:
// Read and Write carry the bytes the connection protects, and the
// ConnectionState of the *tls.Conn tells the server name and the protocol the
// client asked for. Its Reject closes the connection, the flow being accepted already.
//
// A flow whose handshake fails is closed, and Handler is not called for it.
type Handler struct {
	// Config configures the TLS connections. It must provide the
	// certificates, in Certificates, GetCertificate or GetConfigForClient.
	Config *tls.Config

	// Handler serves the flows whose handshake is complete.
	Handler netflow.Handler

	// HandshakeTimeout is how long the handshake of a flow may take. If
	// zero or negative, it is 10 seconds.
	HandshakeTimeout time.Duration
}

// ServeFlow accepts the TCP flow f, completes the TLS handshake of its
// connection within HandshakeTimeout, and calls the Handler of h with the
// flow of the TLS connection, which it closes once that returns. A handshake
// that fails, or that ctx ends, closes the connection.
func (h *Handler) ServeFlow(ctx context.Context, f netflow.Flow) {
	tf, ok := f.(netflow.TCPFlow)
	if f.Network() != "tcp" || !ok || h.Config == nil || h.Handler == nil {
		f.Reject()
		return
	}
	raw, err := tf.AcceptTCP()
	if err != nil {
		return
	}
	conn := tls.Server(raw, h.Config)
	defer conn.Close()
	handshakeCtx, cancel := context.WithTimeout(ctx, positive.Or(h.HandshakeTimeout, 10*time.Second))
	err = conn.HandshakeContext(handshakeCtx)
	cancel()
	if err != nil {
		return
	}
	// The flow is accepted already, so its Reject can only reset the connection under the TLS one.
	h.Handler.ServeFlow(ctx, capture.NewFlow(f.Network(), f.Target(), f.Client(),
		func() (net.Conn, error) { return conn, nil },
		capture.Refuse{Reject: func() { connwrap.Reset(conn) }}).Served())
}
