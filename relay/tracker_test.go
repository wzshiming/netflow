package relay

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/addrport"
	"github.com/wzshiming/netflow/datagram"
	"github.com/wzshiming/netflow/handler/udp"
)

// testNet dials TCP and listens UDP on loopback, whatever address it is asked for, keeping the family.
type testNet struct{ t *testing.T }

func (n testNet) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	ln, err := net.Listen(network, address)
	if err != nil {
		return nil, err
	}
	n.t.Cleanup(func() { ln.Close() })
	go func() {
		if c, err := ln.Accept(); err == nil {
			n.t.Cleanup(func() { c.Close() })
		}
	}()
	return (&net.Dialer{}).DialContext(ctx, network, ln.Addr().String())
}

func (n testNet) ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error) {
	return (&net.ListenConfig{}).ListenPacket(ctx, network, address)
}

func TestTrackerClosesOnlyTheChangedNetwork(t *testing.T) {
	tr := &tracker{}
	dial, listen := tr.DialContext(testNet{t}.DialContext), tr.ListenPacket(testNet{t}.ListenPacket)
	ctx := t.Context()
	tcp4, err := dial(ctx, "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp4.Close()
	udp4, err := listen(ctx, "udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udp4.Close()
	udp6, err := listen(ctx, "udp6", "[::1]:0")
	if err != nil {
		t.Skipf("no IPv6 loopback: %v", err)
	}
	defer udp6.Close()

	if n, err := tr.CloseNetwork("ip6"); n != 1 || err != nil {
		t.Errorf("CloseNetwork(ip6) = %d, %v; want 1", n, err)
	}
	if _, err := udp6.WriteTo([]byte("x"), udp6.LocalAddr()); !errors.Is(err, net.ErrClosed) {
		t.Errorf("IPv6 packet conn write after CloseNetwork(ip6) = %v, want net.ErrClosed", err)
	}
	if _, err := udp4.WriteTo([]byte("x"), udp4.LocalAddr()); err != nil {
		t.Errorf("IPv4 packet conn write after CloseNetwork(ip6) = %v, want it still open", err)
	}

	if n, err := tr.CloseNetwork("ip4"); n != 2 || err != nil {
		t.Errorf("CloseNetwork(ip4) = %d, %v; want 2", n, err)
	}
	if _, err := tcp4.Write([]byte("x")); !errors.Is(err, net.ErrClosed) {
		t.Errorf("TCP write after CloseNetwork(ip4) = %v, want net.ErrClosed", err)
	}
	if n, err := tr.CloseNetwork("ip4"); n != 0 || err != nil {
		t.Errorf("CloseNetwork(ip4) again = %d, %v; want 0: closed conns stay tracked", n, err)
	}
}

func TestTrackerForgetsConnsClosedByTheirHandler(t *testing.T) {
	tr := &tracker{}
	dial, listen := tr.DialContext(testNet{t}.DialContext), tr.ListenPacket(testNet{t}.ListenPacket)
	conn, err := dial(t.Context(), "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	pc, err := listen(t.Context(), "udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	pc.Close()
	if n := len(tr.conns); n != 0 {
		t.Errorf("tracker holds %d conns after both were closed, want 0", n)
	}
}

func TestConnPassesHalfCloseOn(t *testing.T) {
	tr := &tracker{}
	dial := tr.DialContext(testNet{t}.DialContext)
	conn, err := dial(t.Context(), "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	cw, ok := conn.(interface{ CloseWrite() error })
	if !ok {
		t.Fatalf("%T has no CloseWrite", conn)
	}
	if err := cw.CloseWrite(); err != nil {
		t.Errorf("CloseWrite = %v, want nil", err)
	}
}

// otherAddr is an address of none of the types of the standard library, read by its String.
type otherAddr string

func (a otherAddr) Network() string { return "other" }
func (a otherAddr) String() string  { return string(a) }

func TestIsIPv6(t *testing.T) {
	for _, tc := range []struct {
		addr net.Addr
		want bool
	}{
		{&net.UDPAddr{IP: net.IPv4(1, 2, 3, 4), Port: 5}, false},
		{&net.UDPAddr{IP: net.IPv6loopback, Port: 5}, true},
		{&net.TCPAddr{IP: net.ParseIP("::ffff:1.2.3.4"), Port: 5}, false},
		{&net.UDPAddr{IP: net.IPv6zero, Port: 5}, true},
		{&net.IPAddr{IP: net.IPv6loopback}, true},
		{&net.IPAddr{IP: net.IPv4(1, 2, 3, 4)}, false},
		{(*net.UDPAddr)(nil), false},
		{otherAddr("[2001:db8::1]:5"), true},
		{otherAddr("192.0.2.1:5"), false},
		{otherAddr("not an address"), false},
		{nil, false},
	} {
		if got := isIPv6(tc.addr); got != tc.want {
			t.Errorf("isIPv6(%v) = %t, want %t", tc.addr, got, tc.want)
		}
	}
}

func TestConnPassesTheDialledConnOnForACopy(t *testing.T) {
	tr := &tracker{}
	dial := tr.DialContext(testNet{t}.DialContext)
	conn, err := dial(t.Context(), "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	relayed, ok := conn.(interface{ RelayConn() net.Conn })
	if !ok {
		t.Fatalf("%T has no RelayConn", conn)
	}
	if _, ok := relayed.RelayConn().(*net.TCPConn); !ok {
		t.Errorf("RelayConn = %T, want the *net.TCPConn that was dialled", relayed.RelayConn())
	}
	if _, ok := conn.(io.ReaderFrom); !ok {
		t.Errorf("%T is no io.ReaderFrom, so a copy to it would leave the kernel", conn)
	}
	if _, ok := conn.(io.WriterTo); !ok {
		t.Errorf("%T is no io.WriterTo, so a copy from it would leave the kernel", conn)
	}
}

// A nil dial and a nil listen are those of the zero net.Dialer and net.ListenConfig, whose conns the tracker keeps as any other.
func TestNilDialAndListenAreThoseOfTheStandardLibrary(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var tr tracker
	dial, listen := tr.DialContext(nil), tr.ListenPacket(nil)
	conn, err := dial(t.Context(), "tcp4", ln.Addr().String())
	if err != nil {
		t.Fatalf("the function of DialContext(nil) = %v", err)
	}
	defer conn.Close()
	pc, err := listen(t.Context(), "udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("the function of ListenPacket(nil) = %v", err)
	}
	defer pc.Close()
	if n := len(tr.conns); n != 2 {
		t.Fatalf("the zero tracker holds %d conns after a dial and a listen, want 2", n)
	}
}

func TestCloseNetworkRejectsOtherNetworks(t *testing.T) {
	tr := &tracker{}
	dial := tr.DialContext(testNet{t}.DialContext)
	conn, err := dial(t.Context(), "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	for _, network := range []string{"", "ip", "tcp4", "IPv4"} {
		n, err := tr.CloseNetwork(network)
		if want := net.UnknownNetworkError(network); n != 0 || err != want {
			t.Errorf("CloseNetwork(%q) = %d, %v; want 0, %v", network, n, err, want)
		}
	}
	if _, err := conn.Write([]byte("x")); err != nil {
		t.Errorf("write after CloseNetwork of unknown networks = %v, want the conn still open", err)
	}
}

// countCloser counts its Close calls.
type countCloser struct{ closed int }

func (c *countCloser) Close() error {
	c.closed++
	return nil
}

// CloseNetwork closes the conns of its network and no other, also on a machine without IPv6.
func TestCloseNetworkClosesTheConnsOfItsNetworkAlone(t *testing.T) {
	var tr tracker
	v4, v6 := &countCloser{}, &countCloser{}
	tr.add(v4, false)
	tr.add(v6, true)
	if n, err := tr.CloseNetwork("ip6"); n != 1 || err != nil || v6.closed != 1 || v4.closed != 0 {
		t.Fatalf("CloseNetwork(ip6) = %d, %v, closing the IPv6 conn %d times and the IPv4 one %d; want 1, nil, once and never", n, err, v6.closed, v4.closed)
	}
	if n, err := tr.CloseNetwork("ip4"); n != 1 || err != nil || v4.closed != 1 {
		t.Fatalf("CloseNetwork(ip4) = %d, %v, closing the IPv4 conn %d times; want 1, nil and once", n, err, v4.closed)
	}
}

// A reader waits for a datagram of a tracked conn, and holds no buffer until then: of a socket, of a session of udp.Proxied and of a dialled association.
func TestTrackedPacketConnCanBeWaitedOn(t *testing.T) {
	echo, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		buf := make([]byte, 64)
		for {
			n, from, err := echo.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			echo.WriteToUDPAddrPort(buf[:n], from)
		}
	}()
	target := echo.LocalAddr().(*net.UDPAddr).AddrPort()
	var tr tracker
	associate := tr.DialContext(func(ctx context.Context, network, address string) (net.Conn, error) {
		sock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			return nil, err
		}
		return association{sock}, nil
	})
	for name, open := range map[string]func() (net.PacketConn, error){
		"socket": func() (net.PacketConn, error) { return tr.ListenPacket(nil)(t.Context(), "udp4", "127.0.0.1:0") },
		"session of a conn per destination": func() (net.PacketConn, error) {
			return tr.ListenPacket(udp.Proxied(&net.Dialer{}, udp.ProxiedOptions{}))(t.Context(), "udp4", ":0")
		},
		"full cone session": func() (net.PacketConn, error) {
			return tr.ListenPacket(udp.Proxied(netflow.DialFunc(associate), udp.ProxiedOptions{}))(t.Context(), "udp4", ":0")
		},
	} {
		t.Run(name, func(t *testing.T) {
			pc, err := open()
			if err != nil {
				t.Fatal(err)
			}
			defer pc.Close()
			wait := datagram.Waiter(pc)
			if wait == nil {
				t.Fatal("a reader cannot wait on it, so it holds a buffer while idle")
			}
			waited := make(chan error, 1)
			go func() { waited <- wait() }()
			select {
			case err := <-waited:
				t.Fatalf("the wait returned %v without a datagram", err)
			case <-time.After(20 * time.Millisecond):
			}
			if _, err := addrport.WriteTo(pc, []byte("x"), target); err != nil {
				t.Fatal(err)
			}
			select {
			case err := <-waited:
				if err != nil {
					t.Fatalf("the wait for the reply returned %v", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("the wait goes on with a reply to read")
			}
			buf := make([]byte, 64)
			if n, from, err := addrport.ReadFrom(pc, buf); err != nil || string(buf[:n]) != "x" || from != target {
				t.Fatalf("read %q from %v, %v, want the reply from %v", buf[:n], from, err, target)
			}
		})
	}
}

// association is a dialled conn that can address any destination, as the UDP association of a SOCKS5 proxy can: a net.PacketConn that is no *net.UDPConn.
type association struct{ *net.UDPConn }

// A dialled conn that can address any destination stays a net.PacketConn through the tracker, and a dialled *net.UDPConn, connected to its target alone, stays no packet conn that a relay would send to any destination through.
func TestTrackerKeepsWhetherADialledConnAddressesAnyDestination(t *testing.T) {
	sock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	var tr tracker
	dial := tr.DialContext(func(ctx context.Context, network, address string) (net.Conn, error) {
		return association{sock}, nil
	})
	conn, err := dial(t.Context(), "udp", "192.0.2.1:53")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := conn.(net.PacketConn); !ok {
		t.Errorf("the tracked conn of a %T is a %T, no net.PacketConn", association{}, conn)
	}
	if n, _ := tr.CloseNetwork("ip4"); n != 1 {
		t.Errorf("CloseNetwork(ip4) = %d, want the association tracked", n)
	}

	connected, err := tr.DialContext(nil)(t.Context(), "udp4", sock.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer connected.Close()
	if _, ok := connected.(net.PacketConn); ok {
		t.Errorf("the tracked conn of a dialled *net.UDPConn is a %T, a net.PacketConn", connected)
	}
}

// udp.Proxied relays a session full cone through a tracked dial of a conn that can address any destination: one dial, whatever the destinations.
func TestProxiedThroughTheTrackerIsFullCone(t *testing.T) {
	var dials int
	var tr tracker
	dial := tr.DialContext(func(ctx context.Context, network, address string) (net.Conn, error) {
		dials++
		sock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			return nil, err
		}
		return association{sock}, nil
	})
	pc, err := udp.Proxied(netflow.DialFunc(dial), udp.ProxiedOptions{})(t.Context(), "udp4", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	for _, port := range []int{9, 7} {
		if _, err := pc.WriteTo([]byte("x"), &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port}); err != nil {
			t.Fatalf("WriteTo port %d = %v", port, err)
		}
	}
	if dials != 1 {
		t.Errorf("dialled %d times for two destinations, want once: the session is full cone", dials)
	}
}
