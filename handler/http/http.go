// Package http provides a [netflow.Handler] that serves TCP flows as HTTP
// connections, or as HTTPS ones, calling an [http.Handler] of package net/http
// for their requests.
//
// Register a [Handler] on a [netflow.ServeMux] for the "tcp" network; the
// package registers nothing itself:
//
//	mux.Handle("tcp", ":80", &http.Handler{Handler: handler})
//	mux.Handle("tcp", ":443", &http.Handler{Handler: handler, TLSConfig: config})
//
// A Handler with a TLSConfig serves HTTP/1.1 and HTTP/2 over TLS, and no
// HTTP/3: a client that tries QUIC first falls back to TCP once its UDP
// session is rejected, as [netflow.RejectHandler] rejects one:
//
//	mux.Handle("udp", ":443", netflow.RejectHandler())
//
// A server that needs more of an [http.Server] than a Handler has, its timeouts
// or its Shutdown, serves a [netflow.Listener] in its place.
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
// its listener. With a TLSConfig the connection is an HTTPS one, a TLS
// connection configured by it, as [http.Server.ServeTLS] serves, with HTTP/2
// for the clients that ask for it. It rejects the flows of other networks.
//
// The RemoteAddr of a request is the client of its flow, and the target the
// client dialled is the value of [http.LocalAddrContextKey] in the context of
// the request.
//
// The zero value is a Handler that serves HTTP with [http.DefaultServeMux]. A
// Handler whose TLSConfig provides no certificate serves nothing: it rejects
// every flow. A Handler must not be copied after first use, and its fields
// must not be changed once it serves a flow.
type Handler struct {
	// Handler is the handler invoked for the requests. If nil,
	// [http.DefaultServeMux] is used.
	Handler http.Handler

	// TLSConfig, unless nil, has the flows served as HTTPS, and configures
	// their TLS connections. It must provide the certificates, in
	// Certificates, GetCertificate or GetConfigForClient.
	TLSConfig *tls.Config

	once     sync.Once
	server   *http.Server
	listener *netflow.Listener
}

// start returns the listener the flows are handed to, and has the server of h
// serve it, over TLS with a TLSConfig, at its first call.
func (h *Handler) start() *netflow.Listener {
	h.once.Do(func() {
		h.listener = netflow.NewListener()
		h.server = &http.Server{Handler: h.Handler, TLSConfig: h.TLSConfig}
		go func() {
			// A server that stops serving, as one without a certificate
			// does at once, has the flows rejected and not kept waiting.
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

// ServeFlow accepts the TCP flow f and serves the HTTP or HTTPS requests of
// its connection until the connection is closed, by the client, by the server
// as [http.Server] closes one, or by ServeFlow itself as ctx ends.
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
