package netem_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/flowtest"
	"github.com/wzshiming/netflow/handler/icmp"
	"github.com/wzshiming/netflow/handler/netem"
	"github.com/wzshiming/netflow/handler/tcp"
)

var (
	clientAddr = netip.MustParseAddrPort("192.168.1.2:40000")
	targetAddr = netip.MustParseAddrPort("10.0.0.1:80")
)

// pipeConn is one end of a stream that, unlike net.Pipe, half-closes: CloseWrite ends what the other end reads.
type pipeConn struct {
	r *io.PipeReader
	w *io.PipeWriter
}

func duplex() (a, b *pipeConn) {
	ar, bw := io.Pipe()
	br, aw := io.Pipe()
	return &pipeConn{ar, aw}, &pipeConn{br, bw}
}

func (c *pipeConn) Read(b []byte) (int, error)  { return c.r.Read(b) }
func (c *pipeConn) Write(b []byte) (int, error) { return c.w.Write(b) }
func (c *pipeConn) CloseWrite() error           { return c.w.Close() }
func (c *pipeConn) Close() error {
	c.r.Close()
	return c.w.Close()
}
func (c *pipeConn) LocalAddr() net.Addr              { return net.TCPAddrFromAddrPort(targetAddr) }
func (c *pipeConn) RemoteAddr() net.Addr             { return net.TCPAddrFromAddrPort(clientAddr) }
func (c *pipeConn) SetDeadline(time.Time) error      { return nil }
func (c *pipeConn) SetReadDeadline(time.Time) error  { return nil }
func (c *pipeConn) SetWriteDeadline(time.Time) error { return nil }

// serve runs h on f and returns a channel closed once it returned.
func serve(ctx context.Context, h netflow.Handler, f netflow.Flow) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.ServeFlow(ctx, f)
	}()
	return done
}

func TestNilNextRejects(t *testing.T) {
	f := flowtest.NewFlow("tcp", targetAddr, clientAddr, nil)
	(&netem.Handler{}).ServeFlow(context.Background(), f)
	if !f.Rejected() {
		t.Fatal("a Handler without Next did not reject the flow")
	}
}

func TestStreamHandshakeAndLatency(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, server := duplex()
		start := time.Now()
		var acceptedAt time.Time
		echo := netflow.HandlerFunc(func(_ context.Context, f netflow.Flow) {
			conn, err := f.Accept()
			if err != nil {
				return
			}
			acceptedAt = time.Now()
			io.Copy(conn, conn)
			conn.Close()
		})
		h := &netem.Handler{
			Next: echo,
			Link: netem.Link{
				Up:   netem.Profile{Latency: 30 * time.Millisecond},
				Down: netem.Profile{Latency: 20 * time.Millisecond},
			},
		}
		done := serve(t.Context(), h, flowtest.NewFlow("tcp", targetAddr, clientAddr, server))

		if _, err := client.Write([]byte("ping")); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 4)
		if _, err := io.ReadFull(client, buf); err != nil {
			t.Fatal(err)
		}
		// The handshake takes a round trip, the ping and its echo another.
		if got, want := time.Since(start), 100*time.Millisecond; got != want {
			t.Errorf("echo after %v, want %v", got, want)
		}
		if got, want := acceptedAt.Sub(start), 50*time.Millisecond; got != want {
			t.Errorf("accepted after %v, want %v", got, want)
		}
		client.CloseWrite()
		if n, err := client.Read(buf); err != io.EOF {
			t.Errorf("Read after the echo = %d, %v, want EOF", n, err)
		}
		<-done
	})
}

func TestStreamRate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, server := duplex()
		start := time.Now()
		var received time.Duration
		var got []byte
		next := netflow.HandlerFunc(func(_ context.Context, f netflow.Flow) {
			conn, err := f.Accept()
			if err != nil {
				return
			}
			got, _ = io.ReadAll(conn)
			received = time.Since(start)
			conn.Close()
		})
		h := &netem.Handler{Next: next, Link: netem.Link{Up: netem.Profile{Rate: 1000}}}
		done := serve(t.Context(), h, flowtest.NewFlow("tcp", targetAddr, clientAddr, server))

		sent := bytes.Repeat([]byte("x"), 3000)
		client.Write(sent)
		client.CloseWrite()
		<-done
		if !bytes.Equal(got, sent) {
			t.Fatalf("received %d bytes, want the %d sent", len(got), len(sent))
		}
		if want := 3 * time.Second; received != want {
			t.Errorf("3000 bytes at 1000 a second took %v, want %v", received, want)
		}
	})
}

func TestStreamJitterKeepsOrder(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, server := duplex()
		var got []byte
		next := netflow.HandlerFunc(func(_ context.Context, f netflow.Flow) {
			conn, err := f.Accept()
			if err != nil {
				return
			}
			got, _ = io.ReadAll(conn)
			conn.Close()
		})
		h := &netem.Handler{
			Next: next,
			Link: netem.Link{
				Up:     netem.Profile{Latency: 50 * time.Millisecond, Jitter: 40 * time.Millisecond},
				Source: rand.NewPCG(1, 2),
			},
		}
		done := serve(t.Context(), h, flowtest.NewFlow("tcp", targetAddr, clientAddr, server))

		var sent strings.Builder
		for i := range 200 {
			chunk := fmt.Sprintf("%d,", i)
			sent.WriteString(chunk)
			client.Write([]byte(chunk))
			time.Sleep(time.Millisecond)
		}
		client.CloseWrite()
		<-done
		if string(got) != sent.String() {
			t.Fatalf("received %q, want %q", got, sent.String())
		}
	})
}

func TestStreamHalfClosesThroughTCPHandler(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, server := duplex()
		remote, dialled := duplex()
		h := &netem.Handler{
			Next: &tcp.Handler{DialContext: func(context.Context, string, string) (net.Conn, error) { return dialled, nil }},
			Link: netem.Link{
				Up:   netem.Profile{Latency: 10 * time.Millisecond},
				Down: netem.Profile{Latency: 10 * time.Millisecond},
			},
		}
		done := serve(t.Context(), h, flowtest.NewFlow("tcp", targetAddr, clientAddr, server))

		client.Write([]byte("hello"))
		client.CloseWrite()
		if got, err := io.ReadAll(remote); err != nil || string(got) != "hello" {
			t.Fatalf("remote read %q, %v, want hello and EOF", got, err)
		}
		remote.Write([]byte("world"))
		remote.CloseWrite()
		if got, err := io.ReadAll(client); err != nil || string(got) != "world" {
			t.Fatalf("client read %q, %v, want world and EOF", got, err)
		}
		<-done
	})
}

func TestStreamDeliversWhatIsOnTheWayOnceNextReturns(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, server := duplex()
		start := time.Now()
		next := netflow.HandlerFunc(func(_ context.Context, f netflow.Flow) {
			conn, err := f.Accept()
			if err != nil {
				return
			}
			conn.Write([]byte("bye"))
		})
		h := &netem.Handler{Next: next, Link: netem.Link{Down: netem.Profile{Latency: 100 * time.Millisecond}}}
		done := serve(t.Context(), h, flowtest.NewFlow("tcp", targetAddr, clientAddr, server))

		got, err := io.ReadAll(client)
		if err != nil || string(got) != "bye" {
			t.Fatalf("client read %q, %v, want bye and EOF", got, err)
		}
		if elapsed, want := time.Since(start), 200*time.Millisecond; elapsed != want {
			t.Errorf("bye after %v, want %v", elapsed, want)
		}
		<-done
	})
}

func TestStreamReadDeadlineWinsOverWhatIsOnTheWay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, server := duplex()
		var readErr error
		var readAt time.Duration
		start := time.Now()
		next := netflow.HandlerFunc(func(_ context.Context, f netflow.Flow) {
			conn, err := f.Accept()
			if err != nil {
				return
			}
			defer conn.Close()
			conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
			_, readErr = conn.Read(make([]byte, 16))
			readAt = time.Since(start)
		})
		h := &netem.Handler{Next: next, Link: netem.Link{Up: netem.Profile{Latency: time.Second}}}
		done := serve(t.Context(), h, flowtest.NewFlow("tcp", targetAddr, clientAddr, server))
		client.Write([]byte("late"))
		<-done
		if !errors.Is(readErr, os.ErrDeadlineExceeded) {
			t.Fatalf("Read = %v, want %v", readErr, os.ErrDeadlineExceeded)
		}
		// Accepted after the round trip of the handshake, 1s.
		if want := time.Second + 100*time.Millisecond; readAt != want {
			t.Errorf("Read failed after %v, want %v", readAt, want)
		}
	})
}

func TestHandshakeLeftUnansweredWhenCtxEnds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		_, server := duplex()
		f := flowtest.NewFlow("tcp", targetAddr, clientAddr, server)
		var acceptErr error
		next := netflow.HandlerFunc(func(_ context.Context, f netflow.Flow) {
			_, acceptErr = f.Accept()
		})
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Millisecond)
		defer cancel()
		h := &netem.Handler{Next: next, Link: netem.Link{Up: netem.Profile{Latency: time.Second}}}
		h.ServeFlow(ctx, f)
		if !errors.Is(acceptErr, context.DeadlineExceeded) {
			t.Fatalf("Accept = %v, want %v", acceptErr, context.DeadlineExceeded)
		}
		if f.Accepted() {
			t.Fatal("the flow was accepted")
		}
	})
}

// countDatagrams is a handler that records the datagrams of its session until none came for 10 seconds.
type countDatagrams struct {
	got []string
}

func (c *countDatagrams) ServeFlow(_ context.Context, f netflow.Flow) {
	conn, err := f.Accept()
	if err != nil {
		return
	}
	defer conn.Close()
	pc := conn.(net.PacketConn)
	buf := make([]byte, 1500)
	for {
		conn.SetReadDeadline(time.Now().Add(10 * time.Second))
		n, _, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		c.got = append(c.got, string(buf[:n]))
	}
}

func sendDatagrams(s *flowtest.Session, n int) []string {
	var sent []string
	for i := range n {
		d := fmt.Sprint(i)
		sent = append(sent, d)
		s.Send([]byte(d), targetAddr)
	}
	return sent
}

func TestDatagramLoss(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := flowtest.NewSession(clientAddr, targetAddr)
		sendDatagrams(s, 1000)
		next := &countDatagrams{}
		h := &netem.Handler{Next: next, Link: netem.Link{Up: netem.Profile{Loss: 0.25}, Source: rand.NewPCG(1, 2)}}
		h.ServeFlow(t.Context(), flowtest.NewFlow("udp", targetAddr, clientAddr, s))
		if got := len(next.got); got < 650 || got > 850 {
			t.Fatalf("%d of 1000 datagrams arrived with a loss of 25%%", got)
		}
	})
}

func TestDatagramDuplicate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := flowtest.NewSession(clientAddr, targetAddr)
		sent := sendDatagrams(s, 10)
		next := &countDatagrams{}
		h := &netem.Handler{Next: next, Link: netem.Link{Up: netem.Profile{Duplicate: 1}}}
		h.ServeFlow(t.Context(), flowtest.NewFlow("udp", targetAddr, clientAddr, s))
		var want []string
		for _, d := range sent {
			want = append(want, d, d)
		}
		if fmt.Sprint(next.got) != fmt.Sprint(want) {
			t.Fatalf("received %v, want %v", next.got, want)
		}
	})
}

func TestDatagramReorder(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := flowtest.NewSession(clientAddr, targetAddr)
		sent := sendDatagrams(s, 100)
		next := &countDatagrams{}
		h := &netem.Handler{
			Next: next,
			Link: netem.Link{
				Up:     netem.Profile{Latency: 100 * time.Millisecond, Reorder: 0.5},
				Source: rand.NewPCG(1, 2),
			},
		}
		h.ServeFlow(t.Context(), flowtest.NewFlow("udp", targetAddr, clientAddr, s))
		if len(next.got) != len(sent) {
			t.Fatalf("received %d datagrams, want %d", len(next.got), len(sent))
		}
		if fmt.Sprint(next.got) == fmt.Sprint(sent) {
			t.Fatal("datagrams arrived in order with a reorder of 50%")
		}
	})
}

func TestDatagramBufferDropsWhatDoesNotFit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := flowtest.NewSession(clientAddr, targetAddr)
		for range 10 {
			s.Send(make([]byte, 1000), targetAddr)
		}
		next := &countDatagrams{}
		h := &netem.Handler{Next: next, Link: netem.Link{Up: netem.Profile{Rate: 1000, Buffer: 3000}}}
		h.ServeFlow(t.Context(), flowtest.NewFlow("udp", targetAddr, clientAddr, s))
		if got := len(next.got); got != 3 {
			t.Fatalf("%d datagrams of 1000 bytes arrived through a buffer of 3000, want 3", got)
		}
	})
}

func TestDatagramReplyLatencyAndSource(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := flowtest.NewSession(clientAddr, targetAddr)
		other := netip.MustParseAddrPort("10.0.0.2:53")
		start := time.Now()
		next := netflow.HandlerFunc(func(_ context.Context, f netflow.Flow) {
			conn, err := f.Accept()
			if err != nil {
				return
			}
			defer conn.Close()
			conn.(net.PacketConn).WriteTo([]byte("hi"), net.UDPAddrFromAddrPort(other))
		})
		h := &netem.Handler{Next: next, Link: netem.Link{Down: netem.Profile{Latency: 70 * time.Millisecond}}}
		done := serve(t.Context(), h, flowtest.NewFlow("udp", targetAddr, clientAddr, s))
		b, from, ok := s.NextReply(time.Second)
		if !ok || string(b) != "hi" || from != other {
			t.Fatalf("reply %q from %v, %v, want hi from %v", b, from, ok, other)
		}
		if got, want := time.Since(start), 70*time.Millisecond; got != want {
			t.Errorf("reply after %v, want %v", got, want)
		}
		<-done
	})
}

func TestICMPEcho(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, server := net.Pipe()
		defer client.Close()
		start := time.Now()
		h := &netem.Handler{
			Next: icmp.Echo{IdleTimeout: time.Second},
			Link: netem.Link{
				Up:   netem.Profile{Latency: 10 * time.Millisecond},
				Down: netem.Profile{Latency: 20 * time.Millisecond},
			},
		}
		done := serve(t.Context(), h, flowtest.NewFlow("icmp", netip.AddrPortFrom(targetAddr.Addr(), 0), clientAddr, server))
		request := []byte{8, 0, 0, 0, 0, 1, 0, 1, 'p', 'i', 'n', 'g'}
		client.Write(request)
		reply := make([]byte, 64)
		n, err := client.Read(reply)
		if err != nil {
			t.Fatal(err)
		}
		if reply[0] != 0 || string(reply[8:n]) != "ping" {
			t.Fatalf("reply % x, want an echo reply of ping", reply[:n])
		}
		if got, want := time.Since(start), 30*time.Millisecond; got != want {
			t.Errorf("reply after %v, want %v", got, want)
		}
		<-done
	})
}
