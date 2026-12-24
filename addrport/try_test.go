package addrport

import (
	"errors"
	"net"
	"net/netip"
	"runtime"
	"testing"
)

func TestTryWriteToASocket(t *testing.T) {
	loopback := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}
	peer, err := net.ListenUDP("udp4", loopback)
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	to := Of(peer.LocalAddr())
	listen := func(network string) func() (*net.UDPConn, error) {
		return func() (*net.UDPConn, error) { return net.ListenUDP(network, nil) }
	}
	for _, tt := range []struct {
		name string
		open func() (*net.UDPConn, error)
		to   netip.AddrPort
	}{
		{"IPv4", listen("udp4"), to},
		{"IPv4 mapped", listen("udp4"), netip.AddrPortFrom(netip.AddrFrom16(to.Addr().As16()), to.Port())},
		{"both families", listen("udp"), to},
		{"connected", func() (*net.UDPConn, error) { return net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(to)) }, netip.AddrPort{}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			conn, err := tt.open()
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			p := make([]byte, 16)
			for _, payload := range []string{"one", "", "three"} {
				n, err := TryWriteTo(conn, []byte(payload), tt.to)
				if runtime.GOOS == "windows" {
					if !errors.Is(err, errors.ErrUnsupported) {
						t.Fatalf("TryWriteTo = %v, want errors.ErrUnsupported", err)
					}
					return
				}
				if err != nil || n != len(payload) {
					t.Fatalf("TryWriteTo of %q = %d, %v", payload, n, err)
				}
				n, from, err := ReadFrom(peer, p)
				if err != nil || string(p[:n]) != payload || from.Port() != Of(conn.LocalAddr()).Port() {
					t.Fatalf("the peer read %q from %v, %v; want %q", p[:n], from, err, payload)
				}
			}
			conn.Close()
			if _, err := TryWriteTo(conn, p, tt.to); !errors.Is(err, net.ErrClosed) {
				t.Fatalf("TryWriteTo once closed = %v, want net.ErrClosed", err)
			}
		})
	}
}

// overridden embeds a *net.UDPConn to change its writes, which are not to be passed by.
type overridden struct{ *net.UDPConn }

func TestTryWriteToAConnThatCannotTell(t *testing.T) {
	if _, err := TryWriteTo(overridden{}, nil, netip.AddrPort{}); !errors.Is(err, errors.ErrUnsupported) {
		t.Fatalf("TryWriteTo = %v, want errors.ErrUnsupported", err)
	}
}
