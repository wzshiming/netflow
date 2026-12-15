package addrport

import (
	"net"
	"testing"
)

// overriding embeds a *net.UDPConn to change its ReadFrom and WriteTo, which
// ReadFrom and WriteTo must keep to, not reading past them with the
// ReadFromUDPAddrPort and WriteToUDPAddrPort it also has.
type overriding struct {
	*net.UDPConn
	read, written bool
}

func (c *overriding) ReadFrom(b []byte) (int, net.Addr, error) {
	c.read = true
	return c.UDPConn.ReadFrom(b)
}

func (c *overriding) WriteTo(b []byte, addr net.Addr) (int, error) {
	c.written = true
	return c.UDPConn.WriteTo(b, addr)
}

func TestReadFromAndWriteToKeepToAnOverridingConn(t *testing.T) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	c := &overriding{UDPConn: conn}
	self := conn.LocalAddr().(*net.UDPAddr).AddrPort()
	if _, err := WriteTo(c, []byte("x"), self); err != nil || !c.written {
		t.Fatalf("WriteTo = %v, through the overriding WriteTo %v", err, c.written)
	}
	n, from, err := ReadFrom(c, make([]byte, 8))
	if err != nil || n != 1 || from != self || !c.read {
		t.Fatalf("ReadFrom = %d, %v, %v, through the overriding ReadFrom %v; want 1, %v", n, from, err, c.read, self)
	}
}

func TestReadFromAndWriteToOfAUDPConn(t *testing.T) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	self := conn.LocalAddr().(*net.UDPAddr).AddrPort()
	if _, err := WriteTo(conn, []byte("x"), self); err != nil {
		t.Fatal(err)
	}
	n, from, err := ReadFrom(conn, make([]byte, 8))
	if err != nil || n != 1 || from != self {
		t.Fatalf("ReadFrom = %d, %v, %v; want 1, %v", n, from, err, self)
	}
}
