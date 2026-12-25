package udp

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/addrport"
	"github.com/wzshiming/netflow/capture"
)

// tryingSocket is a socket whose datagrams come out of sent, and whose TryWriteToAddrPort returns the error of try, if any.
type tryingSocket struct {
	net.PacketConn
	try    func() error
	tried  atomic.Int64
	sent   chan string
	closed chan struct{}
	once   sync.Once
}

func (s *tryingSocket) WriteToAddrPort(p []byte, _ netip.AddrPort) (int, error) {
	s.sent <- string(p)
	return len(p), nil
}

func (s *tryingSocket) TryWriteToAddrPort(p []byte, addr netip.AddrPort) (int, error) {
	if err := s.try(); err != nil {
		return 0, err
	}
	s.tried.Add(1)
	return s.WriteToAddrPort(p, addr)
}

func (s *tryingSocket) ReadFrom([]byte) (int, net.Addr, error) {
	<-s.closed
	return 0, nil, net.ErrClosed
}

func (s *tryingSocket) Close() error {
	s.once.Do(func() { close(s.closed) })
	return nil
}

// TestConeForwardsInOrder relays the datagrams of a captured session to a socket that takes some at once, some not, or none, with and without a wrapper of the conn that forwards.
func TestConeForwardsInOrder(t *testing.T) {
	client, target := testClient, udpFamilies[0].first
	turn := func() func() error {
		var n atomic.Int64
		return func() error {
			if n.Add(1)%3 == 0 {
				return addrport.ErrWouldBlock
			}
			return nil
		}
	}
	for _, tt := range []struct {
		name     string
		try      func() error
		wrap     func(net.Conn) net.Conn
		forwards bool
	}{
		{"always", func() error { return nil }, nil, true},
		{"at times", turn(), nil, true},
		{"unsupported", func() error { return errors.ErrUnsupported }, nil, false},
		{"wrapped", turn(), func(c net.Conn) net.Conn { return c }, true},
		{"wrapped to read", turn(), func(c net.Conn) net.Conn { return readingConn{c, c.(net.PacketConn)} }, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			const datagrams = 300
			socket := &tryingSocket{try: tt.try, sent: make(chan string, datagrams), closed: make(chan struct{})}
			var h netflow.Handler = &Handler{ListenPacket: func(context.Context, string, string) (net.PacketConn, error) { return socket, nil }}
			if tt.wrap != nil {
				h = netflow.WrapConnHandler(h, func(_ netflow.Flow, c net.Conn) net.Conn { return tt.wrap(c) })
			}
			session := capture.NewSession(datagrams)
			conn := &capture.PacketConn{Session: session, Client: client, Target: target}
			flow := capture.NewFlow("udp", target, client, func() (net.Conn, error) { return conn, nil }, capture.Refuse{Reject: func() {}})
			done := make(chan struct{})
			go func() {
				defer close(done)
				capture.Serve(context.Background(), h, flow, 0, nil)
			}()
			for i := range datagrams {
				session.Deliver(capture.NewDatagram(fmt.Append(nil, i), target))
				if i%10 == 0 {
					// The reader catches up, for those after to be forwarded.
					waitFor(t, func() bool { return len(socket.sent) > i }, "a datagram was not relayed")
				}
			}
			for i := range datagrams {
				if got := testReceive(t, socket.sent, "a datagram"); got != fmt.Sprint(i) {
					t.Fatalf("datagram %d relayed is %s", i, got)
				}
			}
			if forwarded := socket.tried.Load() != 0; forwarded != tt.forwards {
				t.Errorf("forwarded %d datagrams, want some: %v", socket.tried.Load(), tt.forwards)
			}
			session.Close()
			testReceive(t, done, "the end of the session")
		})
	}
}

// readingConn is a wrapper that has every datagram read through it.
type readingConn struct {
	net.Conn
	net.PacketConn
}

func (c readingConn) Close() error                       { return c.Conn.Close() }
func (c readingConn) LocalAddr() net.Addr                { return c.Conn.LocalAddr() }
func (c readingConn) SetDeadline(t time.Time) error      { return c.Conn.SetDeadline(t) }
func (c readingConn) SetReadDeadline(t time.Time) error  { return c.Conn.SetReadDeadline(t) }
func (c readingConn) SetWriteDeadline(t time.Time) error { return c.Conn.SetWriteDeadline(t) }
