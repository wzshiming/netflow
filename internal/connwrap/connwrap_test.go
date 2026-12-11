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
