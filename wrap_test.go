package netflow_test

import (
	"errors"
	"net"
	"net/netip"
	"testing"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/flowtest"
)

type taggedConn struct{ net.Conn }

func TestWrapFlowAcceptReturnsWhatAcceptReturns(t *testing.T) {
	target, client := netip.MustParseAddrPort("10.0.0.1:80"), netip.MustParseAddrPort("192.168.1.2:40000")
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	f := flowtest.NewFlow("tcp", target, client, a)
	w := netflow.WrapFlow(f, func(f netflow.Flow) (net.Conn, error) {
		conn, err := f.Accept()
		if err != nil {
			return nil, err
		}
		return taggedConn{conn}, nil
	})
	if w.Network() != "tcp" || w.Target() != target || w.Client() != client {
		t.Fatalf("wrapped flow is %s %v -> %v, want tcp %v -> %v", w.Network(), w.Client(), w.Target(), client, target)
	}
	conn, err := w.Accept()
	if err != nil {
		t.Fatal(err)
	}
	if tc, ok := conn.(taggedConn); !ok || tc.Conn != a {
		t.Fatalf("Accept returned %T, want the conn of the flow wrapped", conn)
	}
	if !f.Accepted() {
		t.Fatal("the flow wrapped was not accepted")
	}
}

func TestWrapFlowAcceptMayLeaveTheFlowUnanswered(t *testing.T) {
	f := flowtest.NewFlow("udp", netip.MustParseAddrPort("10.0.0.1:53"), netip.MustParseAddrPort("192.168.1.2:40000"), nil)
	refused := errors.New("refused")
	w := netflow.WrapFlow(f, func(netflow.Flow) (net.Conn, error) { return nil, refused })
	if _, err := w.Accept(); !errors.Is(err, refused) {
		t.Fatalf("Accept = %v, want %v", err, refused)
	}
	if f.Accepted() || f.Rejected() {
		t.Fatal("the flow wrapped was answered")
	}
	w.Reject()
	if !f.Rejected() {
		t.Fatal("Reject of the wrapped flow did not reject the flow")
	}
}
