package addrport

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"testing"

	"golang.org/x/sys/unix"
)

// TestUDPNeverWaits floods an interface that nothing reads from, whose queue fills: a UDP socket fails with ENOBUFS or takes the datagram then, but never tells to wait, which takesAny relies on.
func TestUDPNeverWaits(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("needs root for an interface")
	}
	fd, err := unix.Socket(unix.AF_SYSTEM, unix.SOCK_DGRAM, 2) // SYSPROTO_CONTROL
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	var info unix.CtlInfo
	copy(info.Name[:], "com.apple.net.utun_control")
	if err := unix.IoctlCtlInfo(fd, &info); err != nil {
		t.Fatal(err)
	}
	if err := unix.Connect(fd, &unix.SockaddrCtl{ID: info.Id}); err != nil {
		t.Fatal(err)
	}
	name, err := unix.GetsockoptString(fd, 2, 2) // UTUN_OPT_IFNAME
	if err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("ifconfig", name, "198.18.99.1", "198.18.99.2", "up").CombinedOutput(); err != nil {
		t.Fatalf("ifconfig: %v: %s", err, out)
	}
	to := netip.MustParseAddrPort("198.18.99.2:9")
	for _, connected := range []bool{false, true} {
		conn, err := net.ListenUDP("udp4", nil)
		if connected {
			conn, err = net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(to))
		}
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if !takesAny(conn) {
			t.Fatal("takesAny = false for a UDP socket")
		}
		rc, err := conn.SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		var sent, full, noRoom int
		b := make([]byte, 1200)
		for range 50000 {
			if room, err := hasRoom(rc); err != nil {
				t.Fatal(err)
			} else if !room {
				noRoom++
			}
			var sa unix.Sockaddr
			if !connected {
				sa = &unix.SockaddrInet4{Port: int(to.Port()), Addr: to.Addr().As4()}
			}
			// The socket does not block: one that had to wait fails with EAGAIN.
			rc.Control(func(fd uintptr) { err = unix.Sendto(int(fd), b, 0, sa) })
			switch {
			case err == nil:
				sent++
			case errors.Is(err, unix.ENOBUFS):
				full++
			default:
				t.Fatalf("connected %v, after %d datagrams: %v", connected, sent, err)
			}
		}
		t.Logf("connected %v: %d taken, %d failed with ENOBUFS, %d times poll told of no room", connected, sent, full, noRoom)
	}
}
