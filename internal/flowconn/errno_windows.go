package flowconn

import "syscall"

// The Winsock errors, which syscall names only in part.
const (
	wsaENETUNREACH  syscall.Errno = 10051
	wsaECONNRESET   syscall.Errno = 10054
	wsaECONNREFUSED syscall.Errno = 10061
	wsaEHOSTUNREACH syscall.Errno = 10065
)

// The errors a socket fails with, for its peer that reset the connection, refused it or a datagram, and a host or network that cannot be reached: those of Winsock, and the ones syscall makes up for Windows, which a conn of another kind may return.
//
// A UDP socket of package net is told neither of a refused datagram nor of a network that cannot be reached: see go.dev/issue/5834 and go.dev/issue/68614.
var (
	resetErrnos           = []error{wsaECONNRESET, syscall.ECONNRESET}
	refusedErrnos         = []error{wsaECONNREFUSED, syscall.ECONNREFUSED}
	hostUnreachableErrnos = []error{wsaEHOSTUNREACH, syscall.EHOSTUNREACH}
	netUnreachableErrnos  = []error{wsaENETUNREACH, syscall.ENETUNREACH}
)
