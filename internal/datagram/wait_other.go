//go:build !linux && !darwin && !freebsd && !netbsd && !openbsd && !dragonfly && !windows

package datagram

import (
	"errors"
	"syscall"
)

const canWaitRaw = false

func waitRaw(syscall.RawConn) error { return errors.ErrUnsupported }
