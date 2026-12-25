//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly

package addrport

import (
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
)

const canPoll = true

// poll is a look at a socket, kept for the next with its func, so that neither is allocated.
type poll struct {
	writable bool
	look     func(fd uintptr)
}

var polls = sync.Pool{New: func() any {
	p := &poll{}
	p.look = func(fd uintptr) {
		fds := [1]unix.PollFd{{Fd: int32(fd), Events: unix.POLLOUT}}
		n, err := unix.Poll(fds[:], 0)
		p.writable = err == nil && n > 0
	}
	return p
}}

// hasRoom reports whether the socket of rc takes a datagram, or has an error to report, without a wait.
func hasRoom(rc syscall.RawConn) (bool, error) {
	p := polls.Get().(*poll)
	defer polls.Put(p)
	// Control does not wait for a write under way, as Write does.
	err := rc.Control(p.look)
	return p.writable, err
}
