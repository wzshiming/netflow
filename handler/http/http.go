// Package http provides a [netflow.Handler] that serves TCP flows as HTTP
// connections, calling an [http.Handler] of package net/http for their
// requests.
//
// Register a [Handler] on a [netflow.ServeMux] for the "tcp" network; the
// package registers nothing itself:
//
//	mux.Handle("tcp", ":80", &http.Handler{Handler: handler})
//
// A server that needs more of an [http.Server] than a Handler has, its
// timeouts or its Shutdown, serves a [netflow.Listener] in its place.
package http

import (
	"context"
	"crypto/tls"
	"net/http"
	"sync"

	"github.com/wzshiming/netflow"
)

var _ netflow.Handler = (*Handler)(nil)

// A Handler serves a TCP flow as an HTTP connection: it calls Handler for each
// request the client sends, as an [http.Server] does for the connections of
// its listener. It rejects the flows of other networks.
//
// The RemoteAddr of a request is the client of its flow, and the target the
// client dialled is the value of [http.LocalAddrContextKey] in the context of
// the request.
//
// The zero value is a Handler that serves with [http.DefaultServeMux]. A
// Handler must not be copied after first use, and its fields must not be
// changed once it serves a flow.
type Handler struct {
	// Handler is the handler invoked for the requests. If nil,
	// [http.DefaultServeMux] is used.
	Handler http.Handler

	// TLSConfig, if not nil, has the flows served as HTTPS: each is a TLS
	// connection configured by it, as [http.Server.ServeTLS] serves one, with
	// HTTP/2 for the clients that ask for it. It must provide the
	// certificates, in Certificates, GetCertificate or GetConfigForClient.
	TLSConfig *tls.Config

	once     sync.Once
	server   *http.Server
	listener *netflow.Listener
}

// start returns the listener the flows are handed to, whose conns the server of h serves from the first call on.
func (h *Handler) start() *netflow.Listener {
	h.once.Do(func() {
		h.listener = netflow.NewListener()
		h.server = &http.Server{Handler: h.Handler, TLSConfig: h.TLSConfig}
		go func() {
			// A server that stops serving, as one without a certificate does at once, has the flows rejected and not kept waiting.
			defer h.listener.Close()
			if h.TLSConfig != nil {
				h.server.ServeTLS(h.listener, "", "")
			} else {
				h.server.Serve(h.listener)
			}
		}()
	})
	return h.listener
}

// ServeFlow accepts the TCP flow f and serves the HTTP requests of its
// connection until the connection is closed, by the client, by the server as
// [http.Server] closes one, or by ServeFlow itself as ctx ends.
func (h *Handler) ServeFlow(ctx context.Context, f netflow.Flow) {
	if f.Network() != "tcp" {
		f.Reject()
		return
	}
	h.start().ServeFlow(ctx, f)
}

// Close closes the Handler: the connections of the flows being served are
// closed, as [http.Server.Close] closes them, and the flows that follow are
// rejected. It returns the error of closing the server, if any.
func (h *Handler) Close() error {
	l := h.start()
	err := h.server.Close()
	l.Close()
	return err
}
