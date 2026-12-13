package udp

import (
	"context"
	"errors"
	"net"
	"os"
	"runtime"
	"slices"
	"syscall"
	"testing"
	"time"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/flowtest"
)

// waitUnreached waits for the session of env to have been sent the errors want.
func (env *testEnv) waitUnreached(t *testing.T, want []flowtest.SentICMP) {
	t.Helper()
	deadline := time.Now().Add(testWait)
	for {
		got := env.session.ICMPErrors()
		if slices.Equal(got, want) {
			return
		}
		if len(got) > len(want) || time.Now().After(deadline) {
			t.Fatalf("the client was sent the ICMP errors %v, want %v", got, want)
		}
		time.Sleep(time.Millisecond)
	}
}

// closedUDPPort returns a loopback address of a UDP port nothing listens on.
func closedUDPPort(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := pc.LocalAddr().String()
	pc.Close()
	return addr
}

func TestATargetThatRefusesADatagramHasTheClientToldSo(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a UDP socket of package net is not told of a refused datagram on Windows: go.dev/issue/5834")
	}
	refusing := closedUDPPort(t)
	h := &Handler{DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, refusing)
	}}
	env := testServe(t, h, testClient, udpFamilies[0].first)
	env.send("anyone there?")
	env.waitUnreached(t, []flowtest.SentICMP{{Target: env.target, Err: netflow.Unreachable(netflow.PortUnreachable)}})
}

// refusedConn is a dialled conn whose reads fail as a refused datagram fails that of a socket.
type refusedConn struct {
	net.Conn
}

func (refusedConn) Read([]byte) (int, error) {
	return 0, &net.OpError{Op: "read", Net: "udp", Err: os.NewSyscallError("recvfrom", syscall.ECONNREFUSED)}
}
func (refusedConn) Write(b []byte) (int, error) { return len(b), nil }
func (refusedConn) Close() error                { return nil }

func TestAConnThatTellsOfARefusedDatagramHasTheClientToldSo(t *testing.T) {
	h := &Handler{DialContext: func(context.Context, string, string) (net.Conn, error) {
		return refusedConn{}, nil
	}}
	env := testServe(t, h, testClient, udpFamilies[0].first)
	env.send("anyone there?")
	env.waitUnreached(t, []flowtest.SentICMP{{Target: env.target, Err: netflow.Unreachable(netflow.PortUnreachable)}})
}

func TestADialThatCannotReachTheTargetHasTheClientToldSo(t *testing.T) {
	for _, tt := range []struct {
		err  error
		code netflow.UnreachableCode
	}{
		{syscall.EHOSTUNREACH, netflow.HostUnreachable},
		{syscall.ENETUNREACH, netflow.NetUnreachable},
	} {
		t.Run(tt.code.String(), func(t *testing.T) {
			h := &Handler{DialContext: func(context.Context, string, string) (net.Conn, error) {
				return nil, &net.OpError{Op: "dial", Net: "udp", Err: os.NewSyscallError("connect", tt.err)}
			}}
			env := testServe(t, h, testClient, udpFamilies[0].first)
			env.send("anyone there?")
			env.waitUnreached(t, []flowtest.SentICMP{{Target: env.target, Err: netflow.Unreachable(tt.code)}})
		})
	}
}

func TestAnotherFailedDialTellsTheClientNothing(t *testing.T) {
	dialled := make(chan struct{}, 1)
	h := &Handler{DialContext: func(context.Context, string, string) (net.Conn, error) {
		dialled <- struct{}{}
		return nil, errors.New("no route through the proxy")
	}}
	env := testServe(t, h, testClient, udpFamilies[0].first)
	env.send("anyone there?")
	<-dialled
	env.cancel()
	<-env.done
	if got := env.session.ICMPErrors(); len(got) != 0 {
		t.Fatalf("the client was sent the ICMP errors %v, want none", got)
	}
}
