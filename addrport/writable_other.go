//go:build !linux && !darwin && !freebsd && !netbsd && !openbsd && !dragonfly

package addrport

import "syscall"

const canPoll = false

func hasRoom(syscall.RawConn) (bool, error) { return false, nil }
