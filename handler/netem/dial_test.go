package netem_test

import (
	"context"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/flowtest"
	"github.com/wzshiming/netflow/handler/netem"
)

func TestDialContextHandshakeLatencyAndLinger(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		remote, dialled := duplex()
		link := netem.Link{
			Up:   netem.Profile{Latency: 30 * time.Millisecond},
			Down: netem.Profile{Latency: 20 * time.Millisecond},
		}
		dial := link.DialContext(func(context.Context, string, string) (net.Conn, error) { return dialled, nil })
		start := time.Now()
		conn, err := dial(t.Context(), "tcp", "10.0.0.1:80")
		if err != nil {
			t.Fatal(err)
		}
		if got, want := time.Since(start), 50*time.Millisecond; got != want {
			t.Errorf("dial returned after %v, want %v", got, want)
		}
		if _, ok := conn.(interface{ CloseWrite() error }); !ok {
			t.Error("the conn of a tcp dial has no CloseWrite")
		}

		start = time.Now()
		conn.Write([]byte("ping"))
		buf := make([]byte, 4)
		if _, err := io.ReadFull(remote, buf); err != nil || string(buf) != "ping" {
			t.Fatalf("remote read %q, %v, want ping", buf, err)
		}
		if got, want := time.Since(start), 30*time.Millisecond; got != want {
			t.Errorf("ping arrived after %v, want %v", got, want)
		}

		start = time.Now()
		remote.Write([]byte("pong"))
		if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "pong" {
			t.Fatalf("read %q, %v, want pong", buf, err)
		}
		if got, want := time.Since(start), 20*time.Millisecond; got != want {
			t.Errorf("pong arrived after %v, want %v", got, want)
		}

		// What was written before Close still arrives, and the end after it.
		conn.Write([]byte("bye"))
		conn.Close()
		if got, err := io.ReadAll(remote); err != nil || string(got) != "bye" {
			t.Fatalf("remote read %q, %v after Close, want bye and EOF", got, err)
		}
		if _, err := conn.Write([]byte("more")); !errors.Is(err, net.ErrClosed) {
			t.Errorf("Write after Close = %v, want %v", err, net.ErrClosed)
		}
		remote.Close()
	})
}

func TestDialContextFailsAfterTheHandshake(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		refused := errors.New("refused")
		dial := netem.Link{Up: netem.Profile{Latency: 40 * time.Millisecond}}.DialContext(func(context.Context, string, string) (net.Conn, error) {
			return nil, refused
		})
		start := time.Now()
		if _, err := dial(t.Context(), "tcp", "10.0.0.1:80"); !errors.Is(err, refused) {
			t.Fatalf("dial = %v, want %v", err, refused)
		}
		if got, want := time.Since(start), 40*time.Millisecond; got != want {
			t.Errorf("dial failed after %v, want %v", got, want)
		}
	})
}

func TestDialContextDatagrams(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		remote, dialled := net.Pipe()
		link := netem.Link{
			Up:   netem.Profile{Latency: 10 * time.Millisecond, Duplicate: 1},
			Down: netem.Profile{Latency: 20 * time.Millisecond},
		}
		dial := link.DialContext(func(context.Context, string, string) (net.Conn, error) { return dialled, nil })
		start := time.Now()
		conn, err := dial(t.Context(), "udp", "10.0.0.1:53")
		if err != nil {
			t.Fatal(err)
		}
		if time.Since(start) != 0 {
			t.Errorf("a udp dial took %v, want no handshake", time.Since(start))
		}
		if _, ok := conn.(net.PacketConn); ok {
			t.Error("the conn of a udp dial is a net.PacketConn")
		}

		conn.Write([]byte("query"))
		buf := make([]byte, 64)
		for range 2 {
			n, err := remote.Read(buf)
			if err != nil || string(buf[:n]) != "query" {
				t.Fatalf("remote read %q, %v, want query twice", buf[:n], err)
			}
		}
		if got, want := time.Since(start), 10*time.Millisecond; got != want {
			t.Errorf("query arrived after %v, want %v", got, want)
		}

		start = time.Now()
		remote.Write([]byte("answer"))
		n, err := conn.Read(buf)
		if err != nil || string(buf[:n]) != "answer" {
			t.Fatalf("read %q, %v, want answer", buf[:n], err)
		}
		if got, want := time.Since(start), 20*time.Millisecond; got != want {
			t.Errorf("answer arrived after %v, want %v", got, want)
		}
		conn.Close()
		remote.Close()
	})
}

// socket is a packet socket of channels: what is put on in it receives, what it sends goes on out.
type socket struct {
	in, out   chan packet
	closed    chan struct{}
	closeOnce sync.Once
}

type packet struct {
	data string
	addr netip.AddrPort
}

func newSocket() *socket {
	return &socket{in: make(chan packet), out: make(chan packet, 16), closed: make(chan struct{})}
}

func (s *socket) ReadFrom(b []byte) (int, net.Addr, error) {
	select {
	case p := <-s.in:
		return copy(b, p.data), net.UDPAddrFromAddrPort(p.addr), nil
	case <-s.closed:
		return 0, nil, net.ErrClosed
	}
}

func (s *socket) WriteTo(b []byte, addr net.Addr) (int, error) {
	s.out <- packet{string(b), addr.(*net.UDPAddr).AddrPort()}
	return len(b), nil
}

func (s *socket) Close() error {
	s.closeOnce.Do(func() { close(s.closed) })
	return nil
}

func (s *socket) LocalAddr() net.Addr              { return net.UDPAddrFromAddrPort(clientAddr) }
func (s *socket) SetDeadline(time.Time) error      { return nil }
func (s *socket) SetReadDeadline(time.Time) error  { return nil }
func (s *socket) SetWriteDeadline(time.Time) error { return nil }

func TestListenPacket(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sock := newSocket()
		link := netem.Link{
			Up:   netem.Profile{Latency: 10 * time.Millisecond},
			Down: netem.Profile{Latency: 20 * time.Millisecond},
		}
		listen := link.ListenPacket(func(context.Context, string, string) (net.PacketConn, error) { return sock, nil })
		pc, err := listen(t.Context(), "udp4", ":0")
		if err != nil {
			t.Fatal(err)
		}
		if pc.LocalAddr().String() != clientAddr.String() {
			t.Errorf("LocalAddr = %v, want %v", pc.LocalAddr(), clientAddr)
		}

		start := time.Now()
		pc.WriteTo([]byte("query"), net.UDPAddrFromAddrPort(targetAddr))
		if p := <-sock.out; p != (packet{"query", targetAddr}) {
			t.Fatalf("socket sent %v, want query to %v", p, targetAddr)
		}
		if got, want := time.Since(start), 10*time.Millisecond; got != want {
			t.Errorf("query sent after %v, want %v", got, want)
		}

		start = time.Now()
		sock.in <- packet{"answer", targetAddr}
		buf := make([]byte, 64)
		n, from, err := pc.ReadFrom(buf)
		if err != nil || string(buf[:n]) != "answer" || from.String() != targetAddr.String() {
			t.Fatalf("ReadFrom = %q from %v, %v, want answer from %v", buf[:n], from, err, targetAddr)
		}
		if got, want := time.Since(start), 20*time.Millisecond; got != want {
			t.Errorf("answer arrived after %v, want %v", got, want)
		}
		if _, err := pc.(net.Conn).Write([]byte("x")); err == nil {
			t.Error("Write of a socket listening, with no destination, succeeded")
		}

		// What was sent before Close is still sent, and the socket closed after it.
		pc.WriteTo([]byte("bye"), net.UDPAddrFromAddrPort(targetAddr))
		pc.Close()
		if p := <-sock.out; p.data != "bye" {
			t.Fatalf("socket sent %v after Close, want bye", p)
		}
		<-sock.closed
	})
}

func TestPresetsCarryAnEcho(t *testing.T) {
	for name, link := range map[string]netem.Link{
		"Broadband":         netem.Broadband,
		"WiFi":              netem.WiFi,
		"LTE":               netem.LTE,
		"HSPA":              netem.HSPA,
		"EDGE":              netem.EDGE,
		"Satellite":         netem.Satellite,
		"LowOrbitSatellite": netem.LowOrbitSatellite,
		"Intercontinental":  netem.Intercontinental,
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				client, server := duplex()
				echo := netflow.HandlerFunc(func(_ context.Context, f netflow.Flow) {
					conn, err := f.Accept()
					if err != nil {
						return
					}
					io.Copy(conn, conn)
					conn.Close()
				})
				link.Source = rand.NewPCG(1, 2)
				done := serve(t.Context(), &netem.Handler{Next: echo, Link: link}, flowtest.NewFlow("tcp", targetAddr, clientAddr, server))
				start := time.Now()
				client.Write([]byte("ping"))
				buf := make([]byte, 4)
				if _, err := io.ReadFull(client, buf); err != nil || string(buf) != "ping" {
					t.Fatalf("echo %q, %v, want ping", buf, err)
				}
				// The handshake and the ping each take a round trip.
				least := 2 * (link.Up.Latency - link.Up.Jitter + link.Down.Latency - link.Down.Jitter)
				most := 2 * (link.Up.Latency + link.Up.Jitter + link.Down.Latency + link.Down.Jitter + time.Millisecond)
				if got := time.Since(start); got < least || got > most {
					t.Errorf("echo after %v, want %v to %v", got, least, most)
				}
				client.CloseWrite()
				<-done
			})
		})
	}
}
