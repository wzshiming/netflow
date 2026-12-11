// Package httpserver serves TCP flows as the connections of an http.Server, which the handlers of handler/http and handler/https share.
package httpserver

import (
	"context"
	"net"
	"net/http"
	"sync"

	"github.com/wzshiming/netflow"
)

// A Server serves TCP flows with an http.Server, started with the first of them, whose listener accepts their conns.
//
// The zero value is a Server ready to use. It must not be copied after first use.
type Server struct {
	once     sync.Once
	server   *http.Server
	listener *netflow.Listener
}

// start returns the listener the flows are handed to. Its first call takes from newServer the http.Server and the method that serves a listener with it, Serve or ServeTLS, and has it serve.
func (s *Server) start(newServer func() (*http.Server, func(net.Listener) error)) *netflow.Listener {
	s.once.Do(func() {
		s.listener = netflow.NewListener()
		server, serve := newServer()
		s.server = server
		go func() {
			// A server that stops serving, as one without a certificate does at once, has the flows rejected and not kept waiting.
			defer s.listener.Close()
			serve(s.listener)
		}()
	})
	return s.listener
}

// ServeFlow rejects f unless its network is tcp, and else has the server accept it and returns once its conn is closed, closing it itself as ctx ends.
func (s *Server) ServeFlow(ctx context.Context, f netflow.Flow, newServer func() (*http.Server, func(net.Listener) error)) {
	if f.Network() != "tcp" {
		f.Reject()
		return
	}
	s.start(newServer).ServeFlow(ctx, f)
}

// Close closes the http.Server, and with it the conns of the flows being served, and has the flows that follow rejected. It returns the error of closing the server, if any.
func (s *Server) Close(newServer func() (*http.Server, func(net.Listener) error)) error {
	l := s.start(newServer)
	err := s.server.Close()
	l.Close()
	return err
}
