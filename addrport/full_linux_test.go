package addrport

import (
	"errors"
	"net"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// TestTryWriteToAFullSocket fills the send buffer of a unix datagram socket, whose datagrams stay in it until they are read, as those of a UDP socket do until its interface sent them.
func TestTryWriteToAFullSocket(t *testing.T) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fds[0])
	defer unix.Close(fds[1])
	rc := rawFD(fds[0])
	if room, err := hasRoom(rc); err != nil || !room {
		t.Fatalf("hasRoom of an empty socket = %v, %v", room, err)
	}
	for err = nil; err == nil; {
		err = unix.Sendto(fds[0], make([]byte, 1024), 0, nil)
	}
	if !errors.Is(err, unix.EAGAIN) {
		t.Fatal(err)
	}
	if room, err := hasRoom(rc); err != nil || room {
		t.Fatalf("hasRoom of a full socket = %v, %v", room, err)
	}
}

type rawFD int

func (fd rawFD) Control(f func(uintptr)) error { f(uintptr(fd)); return nil }
func (rawFD) Read(func(uintptr) bool) error    { return errors.ErrUnsupported }
func (rawFD) Write(func(uintptr) bool) error   { return errors.ErrUnsupported }

// TestHasRoomDoesNotWaitForAWrite asks a socket a write waits on, which holds the lock of the writes.
func TestHasRoomDoesNotWaitForAWrite(t *testing.T) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	rc, err := conn.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	held, release := make(chan struct{}), make(chan struct{})
	defer close(release)
	go rc.Write(func(uintptr) bool {
		close(held)
		<-release
		return true
	})
	<-held
	done := make(chan struct{})
	go func() {
		defer close(done)
		hasRoom(rc)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("hasRoom waited for the write")
	}
}
