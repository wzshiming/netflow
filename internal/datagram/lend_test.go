package datagram

import (
	"errors"
	"net"
	"testing"
	"time"
)

// testWait bounds how long a test waits for a datagram.
const testWait = 5 * time.Second

func udpPair(t *testing.T) (a, b *net.UDPConn) {
	t.Helper()
	a, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close() })
	b, err = net.DialUDP("udp4", nil, a.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { b.Close() })
	return a, b
}

// relay passes its reads on to the conn it wraps, as connwrap.Conn does.
type relay struct{ net.Conn }

func (r relay) RelayConn() net.Conn { return r.Conn }

func TestWaiterOfASocketWaitsForADatagram(t *testing.T) {
	a, b := udpPair(t)
	for name, c := range map[string]any{"socket": a, "wrapped": relay{a}} {
		t.Run(name, func(t *testing.T) {
			wait := Waiter(c)
			if wait == nil {
				t.Skip("no Waiter of a socket on this system")
			}
			waited := make(chan error, 1)
			go func() { waited <- wait() }()
			select {
			case err := <-waited:
				t.Fatalf("wait returned %v before a datagram was sent", err)
			case <-time.After(20 * time.Millisecond):
			}
			b.Write([]byte("ping"))
			select {
			case <-waited:
			case <-time.After(testWait):
				t.Fatal("wait did not return once a datagram was sent")
			}
			// The datagram is left for the read.
			if err := wait(); err != nil {
				t.Fatalf("wait with a datagram queued = %v", err)
			}
			buf := make([]byte, 16)
			a.SetReadDeadline(time.Now().Add(testWait))
			if n, err := a.Read(buf); err != nil || string(buf[:n]) != "ping" {
				t.Fatalf("Read after wait = %q, %v; want ping", buf[:n], err)
			}
		})
	}
}

func TestWaiterReturnsOnClose(t *testing.T) {
	a, _ := udpPair(t)
	wait := Waiter(a)
	if wait == nil {
		t.Skip("no Waiter of a socket on this system")
	}
	waited := make(chan error, 1)
	go func() { waited <- wait() }()
	time.Sleep(10 * time.Millisecond)
	a.Close()
	select {
	case <-waited:
	case <-time.After(testWait):
		t.Fatal("wait did not return once the socket was closed")
	}
}

func TestWaiterOfAConnThatCannotTell(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	if Waiter(a) != nil || Waiter(relay{a}) != nil {
		t.Fatal("Waiter of a pipe is not nil")
	}
}

// waitConn counts its WaitRead calls and returns err.
type waitConn struct {
	net.Conn
	waits int
	err   error
}

func (c *waitConn) WaitRead() error { c.waits++; return c.err }

func TestLenderGivesTheBufferBackBetweenReads(t *testing.T) {
	c := &waitConn{}
	l := LendFor(c)
	if l.Get() == nil || c.waits != 1 {
		t.Fatalf("Get waited %d times, want 1", c.waits)
	}
	l.Done()
	if l.buf != nil {
		t.Fatal("Done kept the buffer of a conn that can wait")
	}
	l.Get()
	l.Close()
	if l.buf != nil || c.waits != 2 {
		t.Fatalf("after Close: buffer %v, waits %d; want none, 2", l.buf != nil, c.waits)
	}
}

func TestLenderHoldsTheBufferOfAConnThatCannotWait(t *testing.T) {
	for name, c := range map[string]any{
		"no WaitRead":    struct{ net.Conn }{},
		"ErrUnsupported": &waitConn{err: errors.ErrUnsupported},
	} {
		t.Run(name, func(t *testing.T) {
			l := LendFor(c)
			first := l.Get()
			l.Done()
			if l.Get() != first {
				t.Fatal("a conn that cannot wait was lent another buffer")
			}
			l.Close()
		})
	}
	c := &waitConn{err: errors.ErrUnsupported}
	l := LendFor(c)
	l.Get()
	l.Done()
	l.Get()
	if c.waits != 1 {
		t.Fatalf("WaitRead called %d times after ErrUnsupported, want 1", c.waits)
	}
}
