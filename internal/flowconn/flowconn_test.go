package flowconn

import (
	"errors"
	"fmt"
	"net"
	"os"
	"syscall"
	"testing"

	"github.com/wzshiming/netflow"
)

func TestCodeOf(t *testing.T) {
	for _, tt := range []struct {
		err  error
		code netflow.UnreachableCode
		ok   bool
	}{
		{syscall.ECONNREFUSED, netflow.PortUnreachable, true},
		{&net.OpError{Op: "read", Net: "udp", Err: os.NewSyscallError("recvfrom", syscall.ECONNREFUSED)}, netflow.PortUnreachable, true},
		{fmt.Errorf("dial: %w", syscall.EHOSTUNREACH), netflow.HostUnreachable, true},
		{syscall.ENETUNREACH, netflow.NetUnreachable, true},
		{net.ErrClosed, 0, false},
		{os.ErrDeadlineExceeded, 0, false},
		{errors.New("other"), 0, false},
		{nil, 0, false},
	} {
		if code, ok := CodeOf(tt.err); code != tt.code || ok != tt.ok {
			t.Errorf("CodeOf(%v) = %v, %v; want %v, %v", tt.err, code, ok, tt.code, tt.ok)
		}
	}
}

func TestCheckCode(t *testing.T) {
	if err := CheckCode(netflow.AdminProhibited); err != nil {
		t.Errorf("CheckCode(AdminProhibited) = %v", err)
	}
	if err := CheckCode(0); err == nil {
		t.Error("CheckCode(0) = nil")
	}
}
