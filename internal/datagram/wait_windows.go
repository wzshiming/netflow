package datagram

import "syscall"

const canWaitRaw = true

// waitRaw waits until the socket of rc is readable, without reading it: the
// Read of a RawConn on Windows waits for that between two calls of its func,
// with a receive of no bytes that peeks at a datagram.
func waitRaw(rc syscall.RawConn) error {
	waited := false
	return rc.Read(func(uintptr) bool {
		done := waited
		waited = true
		return done
	})
}
