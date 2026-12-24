package capture

import (
	"errors"
	"net/netip"
	"slices"
	"testing"

	"github.com/wzshiming/netflow/addrport"
)

// readPayload is the payload of the next datagram of c, which is to have one.
func readPayload(t *testing.T, c *PacketConn) string {
	t.Helper()
	b := make([]byte, 16)
	n, _, err := c.ReadFromAddrPort(b)
	if err != nil {
		t.Fatal(err)
	}
	return string(b[:n])
}

func TestForwardOnlyWhileTheReaderIsDone(t *testing.T) {
	c, _ := testPacketConn()
	var (
		forwarded []string
		result    error
	)
	deliver := func(payload string) { c.Deliver(NewDatagram([]byte(payload), target)) }
	deliver("before")
	if err := addrport.Forward(c, func(p []byte, to netip.AddrPort) error {
		if to != target {
			t.Errorf("forwarded to %v, want %v", to, target)
		}
		if result == nil {
			forwarded = append(forwarded, string(p))
		}
		return result
	}); err != nil {
		t.Fatal(err)
	}
	expect := func(want ...string) {
		t.Helper()
		if !slices.Equal(forwarded, want) {
			t.Fatalf("forwarded %q, want %q", forwarded, want)
		}
	}
	deliver("behind before")
	if got := readPayload(t, c); got != "before" {
		t.Fatalf("read %q, want before", got)
	}
	if got := readPayload(t, c); got != "behind before" {
		t.Fatalf("read %q, want behind before", got)
	}
	// The reader may still be relaying what it read.
	deliver("behind a read")
	expect()
	if got := readPayload(t, c); got != "behind a read" {
		t.Fatalf("read %q, want behind a read", got)
	}
	// It comes back, for a datagram to come.
	deliver("last")
	readPayload(t, c)
	c.done()
	deliver("one")
	deliver("two")
	expect("one", "two")

	// What would wait is left to the reader, and so are those behind it.
	result = addrport.ErrWouldBlock
	deliver("waits")
	result = nil
	deliver("behind it")
	expect("one", "two")
	for _, want := range []string{"waits", "behind it"} {
		if err := c.WaitRead(); err != nil {
			t.Fatal(err)
		}
		if got := readPayload(t, c); got != want {
			t.Fatalf("read %q, want %q", got, want)
		}
	}
	c.done()
	deliver("three")
	expect("one", "two", "three")

	// Another error loses the datagram alone.
	result = errors.New("refused")
	deliver("lost")
	result = nil
	deliver("four")
	expect("one", "two", "three", "four")

	result = errors.ErrUnsupported
	deliver("unsupported")
	result = nil
	readPayload(t, c)
	c.done()
	deliver("queued for good")
	if got := readPayload(t, c); got != "queued for good" {
		t.Fatalf("read %q, want queued for good", got)
	}
	expect("one", "two", "three", "four")
}

func TestForwardGoesOnAfterAFullQueue(t *testing.T) {
	c, _ := testPacketConn()
	forwarded := 0
	result := addrport.ErrWouldBlock
	c.Forward(func([]byte, netip.AddrPort) error {
		if result == nil {
			forwarded++
		}
		return result
	})
	for range 6 {
		c.Deliver(NewDatagram([]byte("x"), target))
	}
	result = nil
	for range 4 {
		readPayload(t, c)
	}
	c.done()
	c.Deliver(NewDatagram([]byte("x"), target))
	if forwarded != 1 {
		t.Fatalf("forwarded %d datagrams once those queued were read, want 1", forwarded)
	}
	c.Close()
	c.Deliver(NewDatagram([]byte("x"), target))
	if forwarded != 1 {
		t.Fatal("forwarded a datagram of a closed session")
	}
}

func BenchmarkForward(b *testing.B) {
	c, _ := testPacketConn()
	c.Forward(func([]byte, netip.AddrPort) error { return nil })
	payload := make([]byte, 1200)
	b.ReportAllocs()
	for b.Loop() {
		c.Deliver(NewDatagram(payload, target))
	}
}
