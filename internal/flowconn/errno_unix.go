//go:build !windows && !plan9

package flowconn

import "syscall"

// The errors a socket fails with, for its peer that reset the connection, refused it or a datagram, and a host or network that cannot be reached.
var (
	resetErrnos           = []error{syscall.ECONNRESET}
	refusedErrnos         = []error{syscall.ECONNREFUSED}
	hostUnreachableErrnos = []error{syscall.EHOSTUNREACH}
	netUnreachableErrnos  = []error{syscall.ENETUNREACH}
)
