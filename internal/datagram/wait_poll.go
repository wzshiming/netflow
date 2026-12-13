//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly

package datagram

import (
	"syscall"

	"golang.org/x/sys/unix"
)

const canWaitRaw = true

// waitRaw waits until the socket of rc is readable, or has an error to report, without reading it.
func waitRaw(rc syscall.RawConn) error {
	return rc.Read(func(fd uintptr) bool {
		fds := [1]unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		n, err := unix.Poll(fds[:], 0)
		// An error, EINTR among them, has the read that follows tell.
		return err != nil || n > 0
	})
}
