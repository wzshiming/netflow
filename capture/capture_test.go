package capture

import (
	"context"
	"errors"
	"log"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wzshiming/netflow"
)

var (
	target = netip.MustParseAddrPort("192.0.2.1:80")
	client = netip.MustParseAddrPort("10.0.0.2:40000")
)

// testFlow returns a flow whose accept hands out one end of a pipe, and the counts of accept and reject calls.
func testFlow() (f *Flow, accepts, rejects *atomic.Int32, peer net.Conn) {
	accepts, rejects = new(atomic.Int32), new(atomic.Int32)
	conn, peer := net.Pipe()
	f = NewFlow("tcp", target, client, func() (net.Conn, error) {
		accepts.Add(1)
		return conn, nil
	}, func() { rejects.Add(1) })
	return f, accepts, rejects, peer
}

func TestFlowAddresses(t *testing.T) {
	f, _, _, _ := testFlow()
	if f.Network() != "tcp" || f.Target() != target || f.Client() != client {
		t.Fatalf("flow = %s %s -> %s, want tcp %s -> %s", f.Network(), f.Client(), f.Target(), client, target)
	}
}

func TestFlowAcceptOnce(t *testing.T) {
	f, accepts, rejects, _ := testFlow()
	if _, err := f.Accept(); err != nil {
		t.Fatalf("Accept = %v", err)
	}
	if _, err := f.Accept(); !errors.Is(err, ErrAccepted) {
		t.Fatalf("second Accept = %v, want ErrAccepted", err)
	}
	f.Reject()
	if accepts.Load() != 1 || rejects.Load() != 0 {
		t.Fatalf("accept called %d times, reject %d, want 1 and 0", accepts.Load(), rejects.Load())
	}
}

func TestFlowRejectOnce(t *testing.T) {
	f, accepts, rejects, _ := testFlow()
	f.Reject()
	f.Reject()
	if _, err := f.Accept(); !errors.Is(err, ErrRejected) {
		t.Fatalf("Accept after Reject = %v, want ErrRejected", err)
	}
	if accepts.Load() != 0 || rejects.Load() != 1 {
		t.Fatalf("accept called %d times, reject %d, want 0 and 1", accepts.Load(), rejects.Load())
	}
}

func TestFlowAcceptErrorAnswers(t *testing.T) {
	failed := errors.New("failed")
	rejected := false
	f := NewFlow("tcp", target, client, func() (net.Conn, error) { return nil, failed }, func() { rejected = true })
	if _, err := f.Accept(); err != failed {
		t.Fatalf("Accept = %v, want %v", err, failed)
	}
	f.Reject()
	if rejected {
		t.Fatal("Reject after a failed Accept rejected the flow")
	}
	if _, err := f.Accept(); !errors.Is(err, ErrRejected) {
		t.Fatalf("Accept after a failed Accept = %v, want ErrRejected", err)
	}
}

func TestServeEndsTheFlow(t *testing.T) {
	t.Run("unanswered", func(t *testing.T) {
		f, _, rejects, _ := testFlow()
		Serve(context.Background(), netflow.HandlerFunc(func(context.Context, netflow.Flow) {}), f, 0, nil)
		if rejects.Load() != 1 {
			t.Fatalf("reject called %d times, want 1", rejects.Load())
		}
	})
	t.Run("accepted", func(t *testing.T) {
		f, _, rejects, peer := testFlow()
		Serve(context.Background(), netflow.HandlerFunc(func(_ context.Context, f netflow.Flow) { f.Accept() }), f, 0, nil)
		if _, err := peer.Read(make([]byte, 1)); err == nil {
			t.Fatal("the conn of the flow is still open")
		}
		if rejects.Load() != 0 {
			t.Fatalf("reject called %d times, want 0", rejects.Load())
		}
	})
}

// logLines is a log writer that hands over every line it is written.
type logLines chan string

func (l logLines) Write(b []byte) (int, error) {
	l <- string(b)
	return len(b), nil
}

func TestServeAnswerTimeout(t *testing.T) {
	f, _, rejects, _ := testFlow()
	lines := make(logLines, 1)
	var acceptErr error
	Serve(context.Background(), netflow.HandlerFunc(func(ctx context.Context, f netflow.Flow) {
		<-ctx.Done()
		for rejects.Load() == 0 {
			time.Sleep(time.Millisecond)
		}
		_, acceptErr = f.Accept()
	}), f, 10*time.Millisecond, log.New(lines, "", 0))
	if !errors.Is(acceptErr, ErrRejected) {
		t.Fatalf("Accept after the answer timeout = %v, want ErrRejected", acceptErr)
	}
	if line := <-lines; !strings.Contains(line, "left unanswered") {
		t.Fatalf("logged %q, want the flow left unanswered", line)
	}
	if rejects.Load() != 1 {
		t.Fatalf("reject called %d times, want 1", rejects.Load())
	}
}

func TestServeAnswerTimeoutAfterAccept(t *testing.T) {
	f, _, rejects, _ := testFlow()
	Serve(context.Background(), netflow.HandlerFunc(func(ctx context.Context, f netflow.Flow) {
		f.Accept()
		select {
		case <-ctx.Done():
			t.Error("the ctx of an accepted flow ended")
		case <-time.After(50 * time.Millisecond):
		}
	}), f, 10*time.Millisecond, nil)
	if rejects.Load() != 0 {
		t.Fatalf("reject called %d times, want 0", rejects.Load())
	}
}

func TestSessionNext(t *testing.T) {
	s := NewSession(2)
	for _, p := range []string{"a", "b", "dropped"} {
		s.Deliver(Datagram{Payload: []byte(p), Target: target})
	}
	for _, want := range []string{"a", "b"} {
		d, err := s.Next()
		if err != nil || string(d.Payload) != want || d.Target != target {
			t.Fatalf("Next = %q %s, %v, want %q %s", d.Payload, d.Target, err, want, target)
		}
	}
	s.SetReadDeadline(time.Now().Add(10 * time.Millisecond))
	if _, err := s.Next(); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("Next past the deadline = %v, want os.ErrDeadlineExceeded", err)
	}
	s.SetReadDeadline(time.Time{})
	s.Deliver(Datagram{Payload: []byte("c")})
	if d, err := s.Next(); err != nil || string(d.Payload) != "c" {
		t.Fatalf("Next after clearing the deadline = %q, %v, want c", d.Payload, err)
	}
}

func TestSessionPassedDeadlineWinsOverQueued(t *testing.T) {
	s := NewSession(64)
	for range 64 {
		s.Deliver(Datagram{Payload: []byte("queued")})
	}
	s.SetDeadline(time.Now().Add(-time.Second))
	for i := range 64 {
		if _, err := s.Next(); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("Next %d past the deadline = %v, want os.ErrDeadlineExceeded", i+1, err)
		}
	}
}

func TestSessionClose(t *testing.T) {
	s := NewSession(64)
	for range 64 {
		s.Deliver(Datagram{Payload: []byte("queued")})
	}
	done := make(chan error)
	go func() {
		s.Close()
		s.Close()
		done <- nil
	}()
	<-done
	if !s.Closed() {
		t.Fatal("Closed = false after Close")
	}
	for i := range 64 {
		if _, err := s.Next(); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("Next %d after Close = %v, want net.ErrClosed", i+1, err)
		}
	}
}

func TestSessionCloseWakesNext(t *testing.T) {
	s := NewSession(1)
	got := make(chan error)
	go func() {
		_, err := s.Next()
		got <- err
	}()
	time.Sleep(10 * time.Millisecond)
	s.Close()
	if err := <-got; !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Next blocked when closed = %v, want net.ErrClosed", err)
	}
}

func TestSessionsStartOnce(t *testing.T) {
	var ss Sessions[string, int]
	starts := 0
	start := func(*Session) int { starts++; return starts }
	a, va, _, ok := ss.Session("a", start)
	if !ok || va != 1 {
		t.Fatalf("Session(a) = %d, %v, want 1, true", va, ok)
	}
	again, vagain, _, _ := ss.Session("a", start)
	if again != a || vagain != 1 || starts != 1 {
		t.Fatalf("Session(a) again started another session")
	}
	a.Close()
	if ss.Len() != 0 {
		t.Fatalf("Len after Close = %d, want 0", ss.Len())
	}
	if b, vb, _, _ := ss.Session("a", start); b == a || vb != 2 {
		t.Fatal("Session(a) after Close returned the closed session")
	}
}

func TestSessionsEvictIdlest(t *testing.T) {
	ss := Sessions[string, struct{}]{Max: 2}
	start := func(*Session) struct{} { return struct{}{} }
	a, _, _, _ := ss.Session("a", start)
	b, _, _, _ := ss.Session("b", start)
	a.Deliver(Datagram{})
	b.Deliver(Datagram{})
	a.Touch()
	c, _, evicted, _ := ss.Session("c", start)
	if !evicted || !b.Closed() || a.Closed() || c.Closed() {
		t.Fatalf("starting a third session of two at most: evicted %v, closed a %v, b %v, c %v; want b alone ended", evicted, a.Closed(), b.Closed(), c.Closed())
	}
	if ss.Len() != 2 {
		t.Fatalf("Len = %d, want 2", ss.Len())
	}
	// The closed session leaves its successor alone.
	b.Close()
	if _, _, evicted, _ := ss.Session("a", start); evicted {
		t.Fatal("a live session was taken for a new one")
	}
}

func TestSessionsStop(t *testing.T) {
	var ss Sessions[string, struct{}]
	a, _, _, _ := ss.Session("a", func(*Session) struct{} { return struct{}{} })
	ss.Stop()
	if !a.Closed() {
		t.Fatal("Stop left a session open")
	}
	if _, _, _, ok := ss.Session("b", func(*Session) struct{} { t.Fatal("a session started after Stop"); return struct{}{} }); ok {
		t.Fatal("Session after Stop = ok")
	}
	ss.Reset()
	if _, _, _, ok := ss.Session("b", func(*Session) struct{} { return struct{}{} }); !ok {
		t.Fatal("Session after Reset = !ok")
	}
	n := 0
	for range ss.All() {
		n++
	}
	if n != 1 {
		t.Fatalf("All yielded %d sessions, want 1", n)
	}
}

func TestServeAnswerTimeoutWithANilLogger(t *testing.T) {
	f, _, rejects, _ := testFlow()
	// A nil *log.Logger logs nothing, as a nil Logger does, rather than panic.
	Serve(context.Background(), netflow.HandlerFunc(func(ctx context.Context, _ netflow.Flow) {
		<-ctx.Done()
	}), f, 10*time.Millisecond, (*log.Logger)(nil))
	if rejects.Load() != 1 {
		t.Fatalf("reject called %d times, want 1", rejects.Load())
	}
}
