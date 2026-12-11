package netflow_test

import (
	"context"
	"errors"
	"net"
	"testing"

	"github.com/wzshiming/netflow"
)

var (
	_ netflow.Dialer         = (*net.Dialer)(nil)
	_ netflow.Dialer         = netflow.DialFunc(nil)
	_ netflow.PacketListener = (*net.ListenConfig)(nil)
	_ netflow.PacketListener = netflow.ListenPacketFunc(nil)
)

func TestDialFuncCallsItself(t *testing.T) {
	want := errors.New("refused")
	var got [2]string
	var d netflow.Dialer = netflow.DialFunc(func(_ context.Context, network, address string) (net.Conn, error) {
		got = [2]string{network, address}
		return nil, want
	})
	if _, err := d.DialContext(context.Background(), "tcp", "192.0.2.1:80"); err != want || got != [2]string{"tcp", "192.0.2.1:80"} {
		t.Errorf("DialContext = %v with %q, want %v with tcp 192.0.2.1:80", err, got, want)
	}
}

func TestListenPacketFuncCallsItself(t *testing.T) {
	var l netflow.PacketListener = netflow.ListenPacketFunc((&net.ListenConfig{}).ListenPacket)
	pc, err := l.ListenPacket(context.Background(), "udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	pc.Close()
}
