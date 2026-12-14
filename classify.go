package netflow

import (
	"errors"
	"net"
)

// ICMPErrorOf returns the ICMP error that err, of a dial or a conn, tells
// refused its target: an [ICMPError] in its chain, which any dialer can
// return, else the error a socket returns when told of one, as
// [syscall.ECONNREFUSED] for a target that refused the connection or a
// datagram, or the Winsock error that tells it on Windows. Those three map to
// [PortUnreachable], and an unreachable host or network to [HostUnreachable]
// or [NetUnreachable]. ok is false for an err that tells of no ICMP error.
//
// A socket tells of the other ICMP errors with numbers that tell of more than
// them, if at all: Linux has a Time Exceeded error fail a connected UDP socket
// with the EHOSTUNREACH of an unreachable host, and a Packet Too Big one with
// an EMSGSIZE that tells no MTU.
func ICMPErrorOf(err error) (e ICMPError, ok bool) {
	if errors.As(err, &e) {
		return e, e.kind != 0
	}
	switch {
	case isAny(err, refusedErrnos):
		return Unreachable(PortUnreachable), true
	case isAny(err, hostUnreachableErrnos):
		return Unreachable(HostUnreachable), true
	case isAny(err, netUnreachableErrnos):
		return Unreachable(NetUnreachable), true
	}
	return ICMPError{}, false
}

// IsReset reports whether err, of a conn, tells that its peer reset the
// connection: [syscall.ECONNRESET], or the WSAECONNRESET of a socket on
// Windows, in its chain. A conn that is no socket tells a reset by returning
// an error that is syscall.ECONNRESET.
func IsReset(err error) bool { return isAny(err, resetErrnos) }

// isTimeout reports whether err tells that a dial or a conn timed out: a
// [net.Error] whose Timeout is true, as a deadline that passed and
// [syscall.ETIMEDOUT] are.
func isTimeout(err error) bool {
	ne, ok := errors.AsType[net.Error](err)
	return ok && ne.Timeout()
}

// isAny reports whether err is any of targets.
func isAny(err error, targets []error) bool {
	for _, target := range targets {
		if errors.Is(err, target) {
			return true
		}
	}
	return false
}
