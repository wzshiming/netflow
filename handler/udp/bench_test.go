package udp

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"sync"
	"testing"

	"github.com/wzshiming/netflow/flowtest"
)

// benchEchoDialer dials conns that return each datagram written to them.
type benchEchoDialer struct{}

func (benchEchoDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	return &benchEcho{datagrams: make(chan []byte, 64), closed: make(chan struct{})}, nil
}

// benchEcho is a dialled conn whose Read returns what Write was given, one datagram each.
type benchEcho struct {
	net.Conn
	datagrams chan []byte
	closed    chan struct{}
	closeOnce sync.Once
}

func (c *benchEcho) Write(b []byte) (int, error) {
	select {
	case c.datagrams <- bytes.Clone(b):
		return len(b), nil
	case <-c.closed:
		return 0, net.ErrClosed
	}
}

func (c *benchEcho) Read(b []byte) (int, error) {
	select {
	case datagram := <-c.datagrams:
		return copy(b, datagram), nil
	case <-c.closed:
		return 0, net.ErrClosed
	}
}

func (c *benchEcho) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return nil
}

// benchEchoServer answers each datagram a loopback UDP socket receives with itself, until b ends, and returns its address.
func benchEchoServer(b *testing.B) netip.AddrPort {
	b.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { conn.Close() })
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := conn.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			conn.WriteToUDPAddrPort(buf[:n], from)
		}
	}()
	return conn.LocalAddr().(*net.UDPAddr).AddrPort()
}

// benchModes are the Handler's modes and the target each sends a datagram to and gets it back from.
var benchModes = []struct {
	name  string
	setup func(b *testing.B) (*Handler, netip.AddrPort)
}{
	{"symmetric", func(b *testing.B) (*Handler, netip.AddrPort) {
		return &Handler{DialContext: benchEchoDialer{}.DialContext}, udpFamilies[0].first
	}},
	{"full cone", func(b *testing.B) (*Handler, netip.AddrPort) {
		return &Handler{ListenPacket: (&net.ListenConfig{}).ListenPacket}, benchEchoServer(b)
	}},
}

// benchRoundTrip sends datagram to target on session and waits for it to come back.
func benchRoundTrip(b *testing.B, session *flowtest.Session, datagram []byte, target netip.AddrPort) {
	session.Send(datagram, target)
	if _, _, ok := session.NextReply(testWait); !ok {
		b.Fatalf("no reply within %v", testWait)
	}
}

// BenchmarkRelay sends a datagram of 1200 bytes, what QUIC sends, through one session to its target and back.
func BenchmarkRelay(b *testing.B) {
	for _, mode := range benchModes {
		b.Run(mode.name, func(b *testing.B) {
			h, target := mode.setup(b)
			session := flowtest.NewSession(testClient, target)
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan struct{})
			go func() {
				defer close(done)
				h.ServeFlow(ctx, flowtest.NewFlow("udp", testClient, target, session))
			}()
			datagram := udpRelayDatagram(1200, 'q')
			benchRoundTrip(b, session, datagram, target)
			b.ReportAllocs()
			b.ResetTimer()
			for range b.N {
				benchRoundTrip(b, session, datagram, target)
			}
			b.StopTimer()
			cancel()
			<-done
		})
	}
}

// BenchmarkSession serves a session of one datagram and its reply from its start to its end, as each query of a client that takes a new port for it is.
func BenchmarkSession(b *testing.B) {
	for _, mode := range benchModes {
		b.Run(mode.name, func(b *testing.B) {
			h, target := mode.setup(b)
			datagram := udpRelayDatagram(64, 'q')
			b.ReportAllocs()
			for range b.N {
				session := flowtest.NewSession(testClient, target)
				ctx, cancel := context.WithCancel(context.Background())
				done := make(chan struct{})
				go func() {
					defer close(done)
					h.ServeFlow(ctx, flowtest.NewFlow("udp", testClient, target, session))
				}()
				benchRoundTrip(b, session, datagram, target)
				cancel()
				<-done
			}
		})
	}
}
