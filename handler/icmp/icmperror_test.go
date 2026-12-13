package icmp

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"syscall"
	"testing"
	"time"

	"github.com/wzshiming/netflow"
)

// icmpError returns the ICMP or ICMPv6 message of e that a router sends about an echo request from client to target under ident.
func icmpError(e netflow.ICMPError, client, target netip.Addr, ident uint16) []byte {
	typ, code, rest, ok := e.ICMPv4()
	request := echo(echoRequest4, 1, "")
	if target.Is6() {
		typ, code, rest, ok = e.ICMPv6()
		request[0] = echoRequest6
	}
	if !ok {
		panic("no message of " + e.Error())
	}
	binary.BigEndian.PutUint16(request[4:], ident)
	message := []byte{typ, code, 0, 0, 0, 0, 0, 0}
	binary.BigEndian.PutUint32(message[4:], rest)
	if target.Is6() {
		header := make([]byte, 40)
		header[0], header[6], header[7] = 0x60, protocolICMP6, 64
		copy(header[8:24], client.AsSlice())
		copy(header[24:40], target.AsSlice())
		return append(append(message, header...), request...)
	}
	header := make([]byte, 20)
	header[0], header[8], header[9] = 0x45, 64, protocolICMP4
	copy(header[12:16], client.AsSlice())
	copy(header[16:20], target.AsSlice())
	return append(append(message, header...), request...)
}

// testErrors are an error of each kind.
var testErrors = []netflow.ICMPError{netflow.Unreachable(netflow.PortUnreachable), netflow.PacketTooBig(1400), netflow.TimeExceeded()}

func TestErrorOfTellsTheErrorsAboutTheRequestsOfASession(t *testing.T) {
	for _, fam := range icmpFamilies {
		t.Run(fam.name, func(t *testing.T) {
			for _, want := range testErrors {
				valid := icmpError(want, fam.client, fam.target, 0x5678)
				if e, ok := errorOf(valid, fam.target, 0x5678, true); !ok || e != want {
					t.Errorf("errorOf the error %v about a request = %v, %v; want it, true", want, e, ok)
				}
				if e, ok := errorOf(valid, fam.target, 0x9999, false); !ok || e != want {
					t.Errorf("errorOf the error %v, its identifier unchecked = %v, %v; want it, true", want, e, ok)
				}
			}
			valid := icmpError(netflow.Unreachable(netflow.HostUnreachable), fam.client, fam.target, 0x5678)
			unknown := append([]byte(nil), valid...)
			unknown[1] = 2 // ICMP's protocol unreachable, ICMPv6's beyond scope
			if fam.target.Is6() {
				unknown[1] = 7 // error in the source routing header
			}
			for name, message := range map[string][]byte{
				"another identifier": icmpError(netflow.Unreachable(netflow.HostUnreachable), fam.client, fam.target, 0x9999),
				"another target":     icmpError(netflow.Unreachable(netflow.HostUnreachable), fam.client, fam.other, 0x5678),
				"truncated":          valid[:len(valid)-1],
				"too short":          valid[:4],
				"an unknown code":    unknown,
				"another type":       append([]byte{fam.reply}, valid[1:]...),
				"a reply quoted":     func() []byte { m := append([]byte(nil), valid...); m[len(m)-8] = fam.reply; return m }(),
			} {
				if e, ok := errorOf(message, fam.target, 0x5678, true); ok {
					t.Errorf("errorOf an error about %s = %v, true; want false", name, e)
				}
			}
		})
	}
	// An IPv4 header may carry options.
	message := icmpError(netflow.Unreachable(netflow.HostUnreachable), icmpFamilies[0].client, icmpFamilies[0].target, 7)
	withOptions := append(append(append([]byte(nil), message[:8]...), 0x46), message[9:28]...)
	withOptions = append(append(withOptions, 1, 1, 1, 0), message[28:]...)
	if e, ok := errorOf(withOptions, icmpFamilies[0].target, 7, true); !ok || e != netflow.Unreachable(netflow.HostUnreachable) {
		t.Errorf("errorOf an error quoting a header with options = %v, %v; want unreachable (host), true", e, ok)
	}
}

// nextError returns the next error the session sent its client within testWait.
func (env *testEnv) nextError(t *testing.T) netflow.ICMPError {
	t.Helper()
	select {
	case e := <-env.icmpErrors:
		return e
	case <-time.After(testWait):
		t.Fatalf("the session sent its client no error within %v", testWait)
		panic("unreachable")
	}
}

func TestHandlerSendsTheClientTheErrorsAboutItsRequests(t *testing.T) {
	for _, fam := range icmpFamilies {
		t.Run(fam.name, func(t *testing.T) {
			env := testServe(t, &Handler{}, "icmp", fam.client, fam.target, false, false)
			sent := env.request(t, echo(fam.request, 1, "x"))
			ident := binary.BigEndian.Uint16(sent.message[4:])
			router := env.socket.addrOf(false, fam.other)
			host := netflow.Unreachable(netflow.HostUnreachable)
			// The error of another session, and one about a request to another target, are not this session's.
			env.socket.received <- packet{icmpError(host, fam.client, fam.target, ident+1), router}
			env.socket.received <- packet{icmpError(host, fam.client, fam.other, ident), router}
			for _, want := range append([]netflow.ICMPError{host}, testErrors...) {
				env.socket.received <- packet{icmpError(want, fam.client, fam.target, ident), router}
				if e := env.nextError(t); e != want {
					t.Fatalf("the session sent its client the error %v, want %v", e, want)
				}
			}
			// The session goes on, and passes no error on as a message.
			reply := echo(fam.reply, 1, "x")
			binary.BigEndian.PutUint16(reply[4:], ident)
			env.socket.received <- packet{reply, sent.peer}
			if got := env.reply(testWait); string(got) != string(reply) {
				t.Fatalf("client got % x after the errors, want the reply % x", got, reply)
			}
			select {
			case e := <-env.icmpErrors:
				t.Fatalf("the session sent its client another error, %v, about another session or target", e)
			default:
			}
		})
	}
}

// readFailure is the error of a read of a socket the kernel reports a queued ICMP error with.
var readFailure = &net.OpError{Op: "read", Net: "udp", Err: os.NewSyscallError("recvfrom", syscall.EHOSTUNREACH)}

// errQueueSocket returns a socket of Linux's kind whose error queue reports errs, or fails with err.
func errQueueSocket(errs []netflow.ICMPError, err error) func(*fakeSocket) *socket {
	return func(s *fakeSocket) *socket {
		return &socket{PacketConn: s, datagram: true, kernelIdent: true, errQueue: func(report func(netflow.ICMPError)) error {
			for _, e := range errs {
				report(e)
			}
			return err
		}}
	}
}

func TestHandlerReadsTheErrorQueueOfItsSocket(t *testing.T) {
	fam := icmpFamilies[0]
	env := testServeSocket(t, &Handler{}, "icmp", fam.client, fam.target, errQueueSocket(testErrors, nil))
	sent := env.request(t, echo(fam.request, 1, "x"))
	env.socket.failures <- readFailure
	for _, want := range testErrors {
		if e := env.nextError(t); e != want {
			t.Fatalf("the session sent its client the error %v, want %v", e, want)
		}
	}
	reply := echo(fam.reply, 1, "x")
	env.socket.received <- packet{reply, sent.peer}
	if got := env.reply(testWait); string(got) != string(reply) {
		t.Fatalf("client got % x after the errors, want the reply % x", got, reply)
	}
}

func TestHandlerEndsWhenItsSocketFailsOtherwise(t *testing.T) {
	fam := icmpFamilies[0]
	for name, tt := range map[string]struct {
		queue   func(*fakeSocket) *socket
		failure error
	}{
		"a read error of no errno":         {errQueueSocket(nil, nil), errors.New("broken")},
		"a failed read of the error queue": {errQueueSocket(nil, errors.New("broken")), readFailure},
		"a socket with no error queue":     {func(s *fakeSocket) *socket { return &socket{PacketConn: s} }, readFailure},
	} {
		t.Run(name, func(t *testing.T) {
			env := testServeSocket(t, &Handler{}, "icmp", fam.client, fam.target, tt.queue)
			env.request(t, echo(fam.request, 1, "x"))
			env.socket.failures <- tt.failure
			env.returned(t, testWait)
		})
	}
}
