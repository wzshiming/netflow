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

// unreachableError returns the ICMP or ICMPv6 Destination Unreachable error of code a router sends about an echo request from client to target under ident.
func unreachableError(client, target netip.Addr, code byte, ident uint16) []byte {
	request := echo(echoRequest4, 1, "")
	if target.Is6() {
		request[0] = echoRequest6
	}
	binary.BigEndian.PutUint16(request[4:], ident)
	if target.Is6() {
		header := make([]byte, 40)
		header[0], header[6], header[7] = 0x60, protocolICMP6, 64
		copy(header[8:24], client.AsSlice())
		copy(header[24:40], target.AsSlice())
		return append(append([]byte{unreachable6, code, 0, 0, 0, 0, 0, 0}, header...), request...)
	}
	header := make([]byte, 20)
	header[0], header[8], header[9] = 0x45, 64, protocolICMP4
	copy(header[12:16], client.AsSlice())
	copy(header[16:20], target.AsSlice())
	return append(append([]byte{unreachable4, code, 0, 0, 0, 0, 0, 0}, header...), request...)
}

func TestUnreachableOfTellsTheErrorsAboutTheRequestsOfASession(t *testing.T) {
	for _, fam := range icmpFamilies {
		t.Run(fam.name, func(t *testing.T) {
			port, unknown := byte(3), byte(4) // fragmentation needed
			if fam.target.Is6() {
				port, unknown = 4, 7 // error in the source routing header
			}
			valid := unreachableError(fam.client, fam.target, port, 0x5678)
			if code, ok := unreachableOf(valid, fam.target, 0x5678, true); !ok || code != netflow.PortUnreachable {
				t.Errorf("unreachableOf the error about a request = %v, %v; want port, true", code, ok)
			}
			if code, ok := unreachableOf(valid, fam.target, 0x9999, false); !ok || code != netflow.PortUnreachable {
				t.Errorf("unreachableOf the error, its identifier unchecked = %v, %v; want port, true", code, ok)
			}
			for name, message := range map[string][]byte{
				"another identifier": unreachableError(fam.client, fam.target, port, 0x9999),
				"another target":     unreachableError(fam.client, fam.other, port, 0x5678),
				"truncated":          valid[:len(valid)-1],
				"too short":          valid[:4],
				"an unknown code":    unreachableError(fam.client, fam.target, unknown, 0x5678),
				"another type":       append([]byte{11}, valid[1:]...),
				"a reply quoted":     func() []byte { m := append([]byte(nil), valid...); m[len(m)-8] = fam.reply; return m }(),
			} {
				if code, ok := unreachableOf(message, fam.target, 0x5678, true); ok {
					t.Errorf("unreachableOf an error about %s = %v, true; want false", name, code)
				}
			}
		})
	}
	// An IPv4 header may carry options.
	message := unreachableError(icmpFamilies[0].client, icmpFamilies[0].target, 1, 7)
	withOptions := append(append(append([]byte(nil), message[:8]...), 0x46), message[9:28]...)
	withOptions = append(append(withOptions, 1, 1, 1, 0), message[28:]...)
	if code, ok := unreachableOf(withOptions, icmpFamilies[0].target, 7, true); !ok || code != netflow.HostUnreachable {
		t.Errorf("unreachableOf an error quoting a header with options = %v, %v; want host, true", code, ok)
	}
}

func TestCodesOfTheErrorsAreThoseOfUnreachableCode(t *testing.T) {
	for _, code := range []netflow.UnreachableCode{netflow.NetUnreachable, netflow.HostUnreachable, netflow.PortUnreachable, netflow.AdminProhibited} {
		v4, _ := code.ICMPv4()
		if got, ok := codeOf4(v4); !ok || got != code {
			t.Errorf("codeOf4(%d) = %v, %v; want %v", v4, got, ok, code)
		}
		v6, _ := code.ICMPv6()
		if got, ok := codeOf6(v6); !ok || got != code {
			t.Errorf("codeOf6(%d) = %v, %v; want %v", v6, got, ok, code)
		}
	}
}

func TestHandlerSendsTheClientTheUnreachableErrorsAboutItsRequests(t *testing.T) {
	for _, fam := range icmpFamilies {
		t.Run(fam.name, func(t *testing.T) {
			env := testServe(t, &Handler{}, "icmp", fam.client, fam.target, false, false)
			sent := env.request(t, echo(fam.request, 1, "x"))
			ident := binary.BigEndian.Uint16(sent.message[4:])
			router := env.socket.addrOf(false, fam.other)
			host := byte(1)
			if fam.target.Is6() {
				host = 3
			}
			// The error of another session, and one about a request to another target, are not this session's.
			env.socket.received <- packet{unreachableError(fam.client, fam.target, host, ident+1), router}
			env.socket.received <- packet{unreachableError(fam.client, fam.other, host, ident), router}
			env.socket.received <- packet{unreachableError(fam.client, fam.target, host, ident), router}
			select {
			case code := <-env.unreached:
				if code != netflow.HostUnreachable {
					t.Fatalf("the session sent its client an error of code %v, want host", code)
				}
			case <-time.After(testWait):
				t.Fatalf("the session sent its client no error within %v", testWait)
			}
			// The session goes on, and passes no error on as a message.
			reply := echo(fam.reply, 1, "x")
			binary.BigEndian.PutUint16(reply[4:], ident)
			env.socket.received <- packet{reply, sent.peer}
			if got := env.reply(testWait); string(got) != string(reply) {
				t.Fatalf("client got % x after the error, want the reply % x", got, reply)
			}
			select {
			case code := <-env.unreached:
				t.Fatalf("the session sent its client a second error, of code %v, about another session or target", code)
			default:
			}
		})
	}
}

// readFailure is the error of a read of a socket the kernel reports a queued ICMP error with.
var readFailure = &net.OpError{Op: "read", Net: "udp", Err: os.NewSyscallError("recvfrom", syscall.EHOSTUNREACH)}

// errQueueSocket returns a socket of Linux's kind whose error queue reports codes, or fails with err.
func errQueueSocket(codes []netflow.UnreachableCode, err error) func(*fakeSocket) *socket {
	return func(s *fakeSocket) *socket {
		return &socket{PacketConn: s, datagram: true, kernelIdent: true, errQueue: func(report func(netflow.UnreachableCode)) error {
			for _, code := range codes {
				report(code)
			}
			return err
		}}
	}
}

func TestHandlerReadsTheErrorQueueOfItsSocket(t *testing.T) {
	fam := icmpFamilies[0]
	env := testServeSocket(t, &Handler{}, "icmp", fam.client, fam.target, errQueueSocket([]netflow.UnreachableCode{netflow.NetUnreachable, netflow.AdminProhibited}, nil))
	sent := env.request(t, echo(fam.request, 1, "x"))
	env.socket.failures <- readFailure
	for _, want := range []netflow.UnreachableCode{netflow.NetUnreachable, netflow.AdminProhibited} {
		select {
		case code := <-env.unreached:
			if code != want {
				t.Fatalf("the session sent its client an error of code %v, want %v", code, want)
			}
		case <-time.After(testWait):
			t.Fatalf("the session sent its client no error within %v", testWait)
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
