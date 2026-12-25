package datagram

import (
	"errors"
	"net"
	"syscall"

	"github.com/wzshiming/netflow/internal/connwrap"
)

// Waiter returns a func that waits until a read of c would not block, so that
// a reader takes a buffer only once a datagram is there; nil if it cannot tell.
// It tells for a c that has a method
//
//	WaitRead() error
//
// as a capture.Session has, for a socket of package net, and for a conn that
// passes its reads on to either, telling so with a method RelayConn() net.Conn,
// or NetPacketConn() net.PacketConn for one that reads its datagrams from the
// conn that returns, in whatever form.
//
// The func returns once the read would not block, or fail: it may return an
// error the read then returns, or none, and it returns [errors.ErrUnsupported]
// where it cannot wait at all.
func Waiter(c any) (wait func() error) {
	for range connwrap.MaxWrappers {
		switch conn := c.(type) {
		case interface{ WaitRead() error }:
			return conn.WaitRead
		case interface{ NetPacketConn() net.PacketConn }:
			c = conn.NetPacketConn()
		case syscall.Conn:
			rc, err := conn.SyscallConn()
			if err != nil || !canWaitRaw {
				return nil
			}
			return func() error { return waitRaw(rc) }
		case interface{ RelayConn() net.Conn }:
			c = conn.RelayConn()
		default:
			return nil
		}
	}
	return nil
}

// A Lender lends a buffer to each read of a conn: where [Waiter] can tell when
// the conn has a datagram, the buffer is taken from the pool once it has one,
// and given back after it is handled, so that a session waiting for its next
// datagram holds no buffer; else one buffer is held from the first read on.
// A Lender is used by one goroutine at a time.
type Lender struct {
	wait func() error
	buf  *[Max]byte
}

// LendFor returns the Lender of the reads of c.
func LendFor(c any) *Lender { return &Lender{wait: Waiter(c)} }

// Get waits until the conn has a datagram, where it can tell, and returns the
// buffer to read it into.
func (l *Lender) Get() *[Max]byte {
	if l.wait != nil {
		if err := l.wait(); errors.Is(err, errors.ErrUnsupported) {
			l.wait = nil
		}
	}
	if l.buf == nil {
		l.buf = Get()
	}
	return l.buf
}

// Done ends the use of the buffer Get returned: it goes back to the pool where
// the next Get waits for a datagram again.
func (l *Lender) Done() {
	if l.wait != nil {
		l.Close()
	}
}

// Close gives the buffer back; the Lender may be used again.
func (l *Lender) Close() {
	if l.buf != nil {
		Put(l.buf)
		l.buf = nil
	}
}
