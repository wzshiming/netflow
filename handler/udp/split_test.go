package udp

import (
	"bytes"
	"context"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/wzshiming/netflow"
)

// divertPrefix starts the datagrams divertMatch reports.
var divertPrefix = []byte("divert:")

func divertMatch(b []byte, _ net.Addr) bool { return bytes.HasPrefix(b, divertPrefix) }

// splitListener opens loopback UDP sockets, or fails with err, and keeps them.
type splitListener struct {
	err error

	mu      sync.Mutex
	sockets []net.PacketConn
}

func (l *splitListener) ListenPacket(ctx context.Context, network, _ string) (net.PacketConn, error) {
	if l.err != nil {
		return nil, l.err
	}
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	l.mu.Lock()
	l.sockets = append(l.sockets, pc)
	l.mu.Unlock()
	return pc, nil
}

func (l *splitListener) opened() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.sockets)
}

var _ netflow.PacketListener = (*splitListener)(nil)

// splitAddrEcho is a UDP server that answers every datagram with its own address, so the reply tells the socket it went to.
func splitAddrEcho(t *testing.T) *net.UDPAddr {
	return proxiedUDPServer(t, func(_ []byte, from net.Addr) []byte { return []byte(from.String()) })
}

func TestSplitMovesASessionToDivertAtItsFirstMatchingDatagram(t *testing.T) {
	server := splitAddrEcho(t)
	inner, direct := &splitListener{}, &splitListener{}
	var matched []string
	match := func(b []byte, addr net.Addr) bool {
		matched = append(matched, addr.String())
		return divertMatch(b, addr)
	}
	pc, err := Split(inner, direct, match).ListenPacket(context.Background(), "udp4", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	if inner.opened() != 0 || direct.opened() != 0 {
		t.Fatal("a socket was opened before the first datagram")
	}
	replies := make(chan string, 8)
	go func() {
		buf := make([]byte, 2048)
		for {
			n, _, err := pc.ReadFrom(buf)
			if err != nil {
				close(replies)
				return
			}
			replies <- string(buf[:n])
		}
	}()
	reply := func() string { return testReceive(t, replies, "the reply") }
	keepalive := append(divertPrefix, "keepalive"...)

	if _, err := pc.WriteTo([]byte("hello"), server); err != nil {
		t.Fatal(err)
	}
	if got := reply(); inner.opened() != 1 || got != inner.sockets[0].LocalAddr().String() {
		t.Fatalf("the first datagram went from %s, want inner's socket", got)
	}
	if _, err := pc.WriteTo(keepalive, server); err != nil {
		t.Fatal(err)
	}
	if got := reply(); direct.opened() != 1 || got != direct.sockets[0].LocalAddr().String() {
		t.Fatalf("the matching datagram went from %s, want divert's socket", got)
	}
	if len(matched) != 2 || matched[1] != server.String() {
		t.Fatalf("match was given the destinations %v, want %s for each datagram", matched, server)
	}
	// The session stays with direct, the socket of inner is closed.
	if _, err := pc.WriteTo([]byte("again"), server); err != nil {
		t.Fatal(err)
	}
	if got := reply(); got != direct.sockets[0].LocalAddr().String() || inner.opened() != 1 || direct.opened() != 1 {
		t.Fatalf("the next datagram went from %s, want direct's socket", got)
	}
	if _, err := inner.sockets[0].WriteTo([]byte("x"), server); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("inner's socket still open: %v", err)
	}
	pc.Close()
	if _, ok := <-replies; ok {
		t.Fatal("a reply after Close")
	}
}

func TestSplitCarriesTheDatagramsInnerRefuses(t *testing.T) {
	server := splitAddrEcho(t)
	refused := errors.New("udp blocked")
	inner, direct := &splitListener{err: refused}, &splitListener{}
	pc, _ := Split(inner, direct, divertMatch).ListenPacket(context.Background(), "udp4", ":0")
	defer pc.Close()
	if _, err := pc.WriteTo(append(divertPrefix, "hello"...), server); err != nil {
		t.Fatal(err)
	}
	pc.SetReadDeadline(time.Now().Add(testWait))
	buf := make([]byte, 2048)
	n, _, err := pc.ReadFrom(buf)
	if err != nil || string(buf[:n]) != direct.sockets[0].LocalAddr().String() {
		t.Fatalf("read %q, %v, want the reply to direct's socket", buf[:n], err)
	}
	if _, err := pc.WriteTo([]byte("plain"), server); err != nil {
		t.Fatalf("a plain datagram after the diverted one: %v", err)
	}

	other, _ := Split(inner, direct, divertMatch).ListenPacket(context.Background(), "udp4", ":0")
	defer other.Close()
	if _, err := other.WriteTo([]byte("plain"), server); !errors.Is(err, refused) {
		t.Fatalf("a plain first datagram: %v, want inner's error", err)
	}
}

func TestSplitCloseEndsAReadBeforeTheFirstDatagram(t *testing.T) {
	pc, _ := Split(&splitListener{}, &splitListener{}, divertMatch).ListenPacket(context.Background(), "udp4", ":0")
	done := make(chan error)
	go func() {
		_, _, err := pc.ReadFrom(make([]byte, 16))
		done <- err
	}()
	time.Sleep(10 * time.Millisecond)
	pc.Close()
	select {
	case err := <-done:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("read ended with %v, want net.ErrClosed", err)
		}
	case <-time.After(testWait):
		t.Fatal("the read did not end")
	}
	if _, err := pc.WriteTo([]byte("x"), &net.UDPAddr{}); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("write after Close: %v", err)
	}
}

func TestSplitWithoutMatchIsInner(t *testing.T) {
	server := splitAddrEcho(t)
	inner, divert := &splitListener{}, &splitListener{}
	pc, err := Split(inner, divert, nil).ListenPacket(context.Background(), "udp4", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	if inner.opened() != 1 {
		t.Fatalf("inner opened %d sockets, want its own at once", inner.opened())
	}
	if _, err := pc.WriteTo(append(divertPrefix, "x"...), server); err != nil || divert.opened() != 0 {
		t.Fatalf("write: %v, divert opened %d sockets, want none", err, divert.opened())
	}
}
