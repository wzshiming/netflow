package addrport

import (
	"errors"
	"net"
	"net/netip"
	"testing"
)

// shifting writes each datagram behind a byte to the conn it wraps.
type shifting struct{ net.PacketConn }

func (c shifting) WriteToAddrPort(b []byte, addr netip.AddrPort) (int, error) {
	n, err := WriteTo(c.PacketConn, append([]byte(">"), b...), addr)
	return n - 1, err
}

func (c shifting) NetPacketConn() net.PacketConn { return c.PacketConn }

// passing passes its datagrams on.
type passing struct{ *net.UDPConn }

func (c passing) RelayConn() net.Conn { return c.UDPConn }

// waiting tells that its writes wait.
type waiting struct{ net.PacketConn }

func (waiting) TryWriteToAddrPort([]byte, netip.AddrPort) (int, error) { return 0, ErrWouldBlock }

func TestTryWriteTo(t *testing.T) {
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	self := Of(socket.LocalAddr())
	for _, tt := range []struct {
		name string
		conn net.PacketConn
		want string
		err  error
	}{
		{name: "socket", conn: socket, want: "x"},
		// The datagram goes through the wrappers, whose socket is only asked.
		{name: "wrapped", conn: shifting{shifting{passing{socket}}}, want: ">>x"},
		{name: "no socket", conn: struct{ net.PacketConn }{socket}, err: errors.ErrUnsupported},
		{name: "no socket yet", conn: shifting{}, err: errors.ErrUnsupported},
		{name: "waits", conn: waiting{socket}, err: ErrWouldBlock},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if tt.err == nil && !canPoll {
				tt.err = errors.ErrUnsupported
			}
			n, err := TryWriteTo(tt.conn, []byte("x"), self)
			if !errors.Is(err, tt.err) || err == nil && n != 1 {
				t.Fatalf("TryWriteTo = %d, %v; want %v", n, err, tt.err)
			}
			if err != nil {
				return
			}
			b := make([]byte, 8)
			if n, _, err := ReadFrom(socket, b); err != nil || string(b[:n]) != tt.want {
				t.Fatalf("read %q, %v; want %q", b[:n], err, tt.want)
			}
		})
	}
	if canPoll {
		socket.Close()
		if _, err := TryWriteTo(socket, nil, self); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("TryWriteTo once closed = %v, want net.ErrClosed", err)
		}
	}
}

func BenchmarkTryWriteTo(b *testing.B) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		b.Fatal(err)
	}
	defer conn.Close()
	to, p := Of(conn.LocalAddr()), make([]byte, 1200)
	for name, write := range map[string]func(net.PacketConn, []byte, netip.AddrPort) (int, error){"WriteTo": WriteTo, "TryWriteTo": TryWriteTo} {
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				write(conn, p, to)
			}
		})
	}
}
