// Package https provides a [netflow.Handler] that serves TCP flows as HTTPS
// connections, calling an [http.Handler] of package net/http for their
// requests.
//
// Register a [Handler] on a [netflow.ServeMux] for the "tcp" network; the
// package registers nothing itself:
//
//	mux.Handle("tcp", ":443", &https.Handler{Handler: handler, TLSConfig: config})
//
// A Handler serves HTTP/1.1 and HTTP/2, and no HTTP/3: a client that tries
// QUIC first falls back to TCP once its UDP session is rejected, as
// [netflow.RejectHandler] rejects one:
//
//	mux.Handle("udp", ":443", netflow.RejectHandler())
//
// The Handler of package handler/http serves the flows as HTTP, without TLS. A
// server that needs more of an [http.Server] than a Handler has, its timeouts
// or its Shutdown, serves a [netflow.Listener] in its place.
package https

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/internal/httpserver"
)

var _ netflow.Handler = (*Handler)(nil)

// A Handler serves a TCP flow as an HTTPS connection: a TLS connection
// configured by TLSConfig, on which it calls Handler for each request the
// client sends, as [http.Server.ServeTLS] does for the connections of its
// listener, with HTTP/2 for the clients that ask for it. It rejects the flows
// of other networks.
//
// The RemoteAddr of a request is the client of its flow, and the target the
// client dialled is the value of [http.LocalAddrContextKey] in the context of
// the request.
//
// A Handler whose TLSConfig provides no certificate serves nothing: it rejects
// every flow. A Handler must not be copied after first use, and its fields
// must not be changed once it serves a flow.
type Handler struct {
	// Handler is the handler invoked for the requests. If nil,
	// [http.DefaultServeMux] is used.
	Handler http.Handler

	// TLSConfig configures the TLS connections. It must provide the
	// certificates, in Certificates, GetCertificate or GetConfigForClient.
	TLSConfig *tls.Config

	server httpserver.Server
}

// newServer returns the server of h and the method that serves a listener with it over TLS.
func (h *Handler) newServer() (*http.Server, func(net.Listener) error) {
	server := &http.Server{Handler: h.Handler, TLSConfig: h.TLSConfig}
	return server, func(l net.Listener) error { return server.ServeTLS(l, "", "") }
}

// ServeFlow accepts the TCP flow f and serves the HTTPS requests of its
// connection until the connection is closed, by the client, by the server as
// [http.Server] closes one, or by ServeFlow itself as ctx ends.
func (h *Handler) ServeFlow(ctx context.Context, f netflow.Flow) {
	h.server.ServeFlow(ctx, f, h.newServer)
}

// Close closes the Handler: the connections of the flows being served are
// closed, as [http.Server.Close] closes them, and the flows that follow are
// rejected. It returns the error of closing the server, if any.
func (h *Handler) Close() error {
	return h.server.Close(h.newServer)
}
