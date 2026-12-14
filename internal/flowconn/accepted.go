package flowconn

import (
	"errors"
	"net"
	"net/netip"
	"sync"

	"github.com/wzshiming/netflow"
)

var (
	// ErrAccepted is the error of an accept of a flow after the flow was
	// accepted.
	ErrAccepted = errors.New("netflow: flow already accepted")
	// ErrRejected is the error of an accept of a flow after the flow was
	// refused.
	ErrRejected = errors.New("netflow: flow already rejected")
)

var (
	_ netflow.TCPFlow  = acceptedTCP{}
	_ netflow.UDPFlow  = acceptedUDP{}
	_ netflow.ICMPFlow = acceptedICMP{}
)

// Accepted returns the flow a handler serves f on once it accepted f, with
// conn: as package sniff serves what it sniffed and handler/tls the TLS
// connection. It is the flow of the network of f, of its target and client,
// whose accept hands out conn, once, with the methods of its network, and
// whose refusals, every one of them, call reject, once, unless conn was
// handed out: f being accepted already, rejecting it is all that is left.
//
// Its Accept, which [netflow.Accept] calls, returns conn as it is, so that a
// [*tls.Conn] stays one.
func Accepted(f netflow.Flow, conn net.Conn, reject func()) netflow.Flow {
	a := &accepted{network: f.Network(), target: f.Target(), client: f.Client(), conn: conn, reject: reject}
	switch a.network {
	case "tcp":
		return acceptedTCP{a}
	case "udp":
		return acceptedUDP{a}
	case "icmp":
		return acceptedICMP{a}
	}
	return a
}

// accepted is a flow accepted already, answered once more by its handler.
type accepted struct {
	network        string
	target, client netip.AddrPort
	conn           net.Conn
	reject         func()

	mu               sync.Mutex
	answered, handed bool
}

func (a *accepted) Network() string        { return a.network }
func (a *accepted) Target() netip.AddrPort { return a.target }
func (a *accepted) Client() netip.AddrPort { return a.client }

// Accept hands out the conn, unless the flow is answered already.
func (a *accepted) Accept() (net.Conn, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.answered {
		if a.handed {
			return nil, ErrAccepted
		}
		return nil, ErrRejected
	}
	a.answered, a.handed = true, true
	return a.conn, nil
}

// Reject calls reject, unless the flow is answered already.
func (a *accepted) Reject() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.answered {
		return
	}
	a.answered = true
	a.reject()
}

// RejectICMP rejects the flow: the client is connected already, and no ICMP
// error refuses a connection it made.
func (a *accepted) RejectICMP(netflow.ICMPError) { a.Reject() }

type acceptedTCP struct{ *accepted }

func (f acceptedTCP) AcceptTCP() (netflow.TCPConn, error) { return AcceptTCP(f.Accept()) }

// Drop rejects the flow: the client is connected already, and cannot be left
// unanswered.
func (f acceptedTCP) Drop() { f.Reject() }

type acceptedUDP struct{ *accepted }

func (f acceptedUDP) AcceptUDP() (netflow.UDPConn, error) { return AcceptUDP(f.Accept()) }

type acceptedICMP struct{ *accepted }

func (f acceptedICMP) AcceptICMP() (netflow.ICMPConn, error) { return AcceptICMP(f.Accept()) }
