//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly

package addrport

import (
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestTryWriteToNeverWaits(t *testing.T) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	raw, err := conn.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	// A write that waits holds the lock of the writes.
	held, release := make(chan struct{}), make(chan struct{})
	go raw.Write(func(uintptr) bool {
		close(held)
		<-release
		return true
	})
	<-held
	defer close(release)
	done := make(chan error, 1)
	go func() {
		_, err := TryWriteTo(conn, []byte("past"), Of(conn.LocalAddr()))
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("TryWriteTo waited for another write")
	}
	for _, addr := range []string{"[::1]:9", "[fe80::1%lo]:9"} {
		if _, err := TryWriteTo(conn, nil, netip.MustParseAddrPort(addr)); !errors.Is(err, ErrWouldBlock) {
			t.Errorf("TryWriteTo %s = %v, want ErrWouldBlock", addr, err)
		}
	}
}

func BenchmarkTryWriteTo(b *testing.B) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		b.Fatal(err)
	}
	defer conn.Close()
	to, p := Of(conn.LocalAddr()), make([]byte, 1200)
	for name, write := range map[string]func(net.PacketConn, []byte, netip.AddrPort) (int, error){"WriteTo": WriteTo, "TryWriteTo": TryWriteTo} {
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				write(conn, p, to)
			}
		})
	}
}
