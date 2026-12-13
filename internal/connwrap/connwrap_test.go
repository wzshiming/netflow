package connwrap

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
)

// halfCloser records a CloseWrite.
type halfCloser struct {
	net.Conn
	closedWrite bool
}

func (c *halfCloser) CloseWrite() error {
	c.closedWrite = true
	return nil
}

func TestConnPassesHalfCloseOn(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	inner := &halfCloser{Conn: a}
	if err := (Conn{Conn: inner}).CloseWrite(); err != nil || !inner.closedWrite {
		t.Errorf("CloseWrite = %v, passed on: %v; want nil, true", err, inner.closedWrite)
	}
	if err := (Conn{Conn: a}).CloseWrite(); !errors.Is(err, errors.ErrUnsupported) {
		t.Errorf("CloseWrite of a conn without one = %v, want errors.ErrUnsupported", err)
	}
}

func TestConnPassesItsConnOnForARelay(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	if got := (Conn{Conn: a}).RelayConn(); got != a {
		t.Errorf("RelayConn = %v, want the conn wrapped", got)
	}
}

func TestConnCopiesThroughItsConn(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	c := Conn{Conn: a}
	go func() {
		c.ReadFrom(strings.NewReader("ping"))
		a.Close()
	}()
	var got bytes.Buffer
	if _, err := io.Copy(&got, Conn{Conn: b}); err != nil || got.String() != "ping" {
		t.Errorf("copy = %q, %v; want %q", got.String(), err, "ping")
	}
}

func TestNilIsTheZeroDialerAndListenConfig(t *testing.T) {
	if DialOrZero(nil) == nil || ListenPacketOrZero(nil) == nil {
		t.Fatal("DialOrZero(nil) or ListenPacketOrZero(nil) is nil")
	}
	pc, err := ListenPacketOrZero(nil)(context.Background(), "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	conn, err := DialOrZero(nil)(context.Background(), "udp", pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()

	called := false
	dial := DialOrZero(func(context.Context, string, string) (net.Conn, error) {
		called = true
		return nil, errors.New("refused")
	})
	if dial(context.Background(), "tcp", "x:1"); !called {
		t.Error("DialOrZero did not return the dial it was given")
	}
}

// resetConn records its Reset and Close.
type resetConn struct {
	net.Conn
	reset, closed bool
}

func (c *resetConn) Reset() error { c.reset = true; return nil }
func (c *resetConn) Close() error { c.closed = true; return nil }

// lingerConn records the linger it is set and its Close.
type lingerConn struct {
	net.Conn
	linger    int
	lingerSet bool
	closed    bool
}

func (c *lingerConn) SetLinger(sec int) error { c.linger, c.lingerSet = sec, true; return nil }
func (c *lingerConn) Close() error            { c.closed = true; return nil }

// netConnWrapper wraps a conn it hands out with NetConn, as a *tls.Conn does.
type netConnWrapper struct {
	inner  net.Conn
	closed bool
	net.Conn
}

func (c *netConnWrapper) NetConn() net.Conn { return c.inner }
func (c *netConnWrapper) Close() error      { c.closed = true; return nil }

// closeConn records its Close.
type closeConn struct {
	net.Conn
	closed bool
}

func (c *closeConn) Close() error { c.closed = true; return nil }

func TestResetUsesTheResetOfTheConn(t *testing.T) {
	c := &resetConn{}
	Reset(Conn{Conn: c})
	if !c.reset || c.closed {
		t.Fatalf("reset %v, closed %v; want true, false", c.reset, c.closed)
	}
}

func TestResetSetsNoLingerBeforeClose(t *testing.T) {
	c := &lingerConn{linger: -1}
	Reset(c)
	if !c.lingerSet || c.linger != 0 || !c.closed {
		t.Fatalf("linger %d set %v, closed %v; want 0, true, true", c.linger, c.lingerSet, c.closed)
	}
}

func TestResetResetsTheConnUnderAWrapperAndClosesIt(t *testing.T) {
	inner := &lingerConn{linger: -1}
	w := &netConnWrapper{inner: inner}
	Reset(w)
	if !inner.lingerSet || inner.linger != 0 || !inner.closed || !w.closed {
		t.Fatalf("inner linger %d set %v closed %v, wrapper closed %v; want 0, true, true, true", inner.linger, inner.lingerSet, inner.closed, w.closed)
	}
}

func TestResetClosesAConnThatCannotReset(t *testing.T) {
	c := &closeConn{}
	Reset(c)
	if !c.closed {
		t.Fatal("the conn was not closed")
	}
}
