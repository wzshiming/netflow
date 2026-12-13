package sniff

import (
	"context"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/flowtest"
)

// resetRecorder is the netflow.TCPConn of a flow, recording its Reset.
type resetRecorder struct {
	net.Conn
	reset atomic.Bool
}

func (c *resetRecorder) CloseWrite() error { return nil }
func (c *resetRecorder) Reset() error {
	c.reset.Store(true)
	return c.Close()
}

func TestTheSniffedTCPFlowPassesItsResetOn(t *testing.T) {
	conn, client := net.Pipe()
	defer client.Close()
	client.SetDeadline(time.Now().Add(testWait))
	rec := &resetRecorder{Conn: conn}
	h := &Handler{Timeout: testWait, Handler: netflow.HandlerFunc(func(_ context.Context, f netflow.Flow) {
		tf, ok := f.(netflow.TCPFlow)
		if !ok {
			t.Errorf("the sniffed flow is a %T, want a netflow.TCPFlow", f)
			return
		}
		tc, err := tf.AcceptTCP()
		if err != nil {
			t.Errorf("AcceptTCP: %v", err)
			return
		}
		tc.Reset()
	})}
	go io.WriteString(client, "GET / HTTP/1.1\r\nHost: a.com\r\n\r\n")
	h.ServeFlow(t.Context(), flowtest.NewFlow("tcp", testTarget, testClient, rec))
	if !rec.reset.Load() {
		t.Fatal("the Reset of the sniffed flow's conn did not reach the flow's")
	}
}

func TestTheRejectOfTheSniffedTCPFlowResetsItsConn(t *testing.T) {
	conn, client := net.Pipe()
	defer client.Close()
	client.SetDeadline(time.Now().Add(testWait))
	rec := &resetRecorder{Conn: conn}
	h := &Handler{Timeout: testWait, Handler: netflow.HandlerFunc(func(_ context.Context, f netflow.Flow) { f.Reject() })}
	go io.WriteString(client, "GET / HTTP/1.1\r\nHost: a.com\r\n\r\n")
	h.ServeFlow(t.Context(), flowtest.NewFlow("tcp", testTarget, testClient, rec))
	if !rec.reset.Load() {
		t.Fatal("the Reject of the sniffed flow did not reset the flow's conn")
	}
}

func TestTheSniffedUDPFlowPassesItsWriteICMPToOn(t *testing.T) {
	session := flowtest.NewSession(testClient, testTarget)
	session.Send([]byte("not quic"), testTarget)
	h := &Handler{Timeout: testWait, Handler: netflow.HandlerFunc(func(_ context.Context, f netflow.Flow) {
		uf, ok := f.(netflow.UDPFlow)
		if !ok {
			t.Errorf("the sniffed flow is a %T, want a netflow.UDPFlow", f)
			return
		}
		uc, err := uf.AcceptUDP()
		if err != nil {
			t.Errorf("AcceptUDP: %v", err)
			return
		}
		if err := uc.WriteICMPTo(netflow.Unreachable(netflow.PortUnreachable), testTarget); err != nil {
			t.Errorf("WriteICMPTo: %v", err)
		}
	})}
	h.ServeFlow(t.Context(), flowtest.NewFlow("udp", testTarget, testClient, session))
	want := []flowtest.SentICMP{{Target: testTarget, Err: netflow.Unreachable(netflow.PortUnreachable)}}
	if got := session.ICMPErrors(); len(got) != 1 || got[0] != want[0] {
		t.Fatalf("the session was sent %v, want %v", got, want)
	}
}
