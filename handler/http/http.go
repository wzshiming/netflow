// Package http provides a [netflow.Handler] that serves TCP flows as HTTP
// connections, calling an [http.Handler] of package net/http for their
// requests.
//
// Register a [Handler] on a [netflow.ServeMux] for the "tcp" network; the
// package registers nothing itself:
//
//	mux.Handle("tcp", ":80", &http.Handler{Handler: handler})
//
// The Handler of package handler/https serves the flows as HTTPS. A server
// that needs more of an [http.Server] than a Handler has, its timeouts or its
// Shutdown, serves a [netflow.Listener] in its place.
package http

import (
	"context"
	"net"
	"net/http"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/internal/httpserver"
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

	server httpserver.Server
}

// newServer returns the server of h and the method that serves a listener with it.
func (h *Handler) newServer() (*http.Server, func(net.Listener) error) {
	server := &http.Server{Handler: h.Handler}
	return server, server.Serve
}

// ServeFlow accepts the TCP flow f and serves the HTTP requests of its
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
