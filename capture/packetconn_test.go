package capture

import (
	"errors"
	"net"
	"net/netip"
	"testing"
)

type write struct {
	payload string
	src     netip.AddrPort
}

// testPacketConn returns a PacketConn of client and target whose WriteFrom records what it is called with.
func testPacketConn() (*PacketConn, *[]write) {
	var writes []write
	c := &PacketConn{Session: NewSession(4), Client: client, Target: target}
	c.WriteFrom = func(b []byte, src netip.AddrPort) (int, error) {
		writes = append(writes, write{string(b), src})
		return len(b), nil
	}
	return c, &writes
}

func TestPacketConnReadFrom(t *testing.T) {
	c, _ := testPacketConn()
	other := netip.MustParseAddrPort("192.0.2.9:53")
	c.Deliver(Datagram{Payload: []byte("query"), Target: other})
	b := make([]byte, 16)
	n, addr, err := c.ReadFrom(b)
	if err != nil || string(b[:n]) != "query" || addr.String() != other.String() {
		t.Fatalf("ReadFrom = %q, %v, %v, want \"query\", %v, nil", b[:n], addr, err, other)
	}
}

func TestPacketConnWrite(t *testing.T) {
	c, writes := testPacketConn()
	mapped := netip.MustParseAddrPort("[::ffff:192.0.2.9]:53")
	if _, err := c.Write([]byte("a")); err != nil {
		t.Fatal(err)
	}
	if _, err := c.WriteTo([]byte("b"), net.UDPAddrFromAddrPort(mapped)); err != nil {
		t.Fatal(err)
	}
	want := []write{{"a", target}, {"b", Unmap(mapped)}}
	if len(*writes) != len(want) || (*writes)[0] != want[0] || (*writes)[1] != want[1] {
		t.Fatalf("WriteFrom calls = %v, want %v", *writes, want)
	}
	if _, err := c.WriteTo([]byte("c"), &net.IPAddr{IP: net.IPv4(192, 0, 2, 9)}); err == nil {
		t.Fatal("WriteTo a *net.IPAddr succeeded")
	}
	c.Close()
	if _, err := c.Write([]byte("d")); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Write after Close = %v, want net.ErrClosed", err)
	}
	if len(*writes) != 2 {
		t.Fatalf("WriteFrom was called %d times, want 2", len(*writes))
	}
}

func TestPacketConnAddrs(t *testing.T) {
	c, _ := testPacketConn()
	if c.LocalAddr().String() != target.String() || c.RemoteAddr().String() != client.String() {
		t.Fatalf("LocalAddr, RemoteAddr = %v, %v, want %v, %v", c.LocalAddr(), c.RemoteAddr(), target, client)
	}
}

func TestAddrPortOf(t *testing.T) {
	v4 := netip.MustParseAddrPort("192.0.2.1:80")
	mapped := netip.MustParseAddrPort("[::ffff:192.0.2.1]:80")
	v6 := netip.MustParseAddrPort("[2001:db8::1]:80")
	for _, tt := range []struct {
		addr net.Addr
		want netip.AddrPort
	}{
		{net.TCPAddrFromAddrPort(mapped), v4},
		{net.UDPAddrFromAddrPort(mapped), v4},
		{net.UDPAddrFromAddrPort(v6), v6},
		{stringAddr(mapped.String()), v4},
		{stringAddr("not an address"), netip.AddrPort{}},
		{nil, netip.AddrPort{}},
	} {
		if got := AddrPortOf(tt.addr); got != tt.want {
			t.Errorf("AddrPortOf(%v) = %v, want %v", tt.addr, got, tt.want)
		}
	}
}

// stringAddr is a net.Addr of another type than the net package's.
type stringAddr string

func (a stringAddr) Network() string { return "test" }
func (a stringAddr) String() string  { return string(a) }
