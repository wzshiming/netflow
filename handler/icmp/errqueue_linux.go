package icmp

import (
	"errors"
	"net"
	"os"
	"syscall"

	"github.com/wzshiming/netflow"
)

const (
	// soEEOriginICMP and soEEOriginICMP6 are Linux's SO_EE_ORIGIN_ICMP and SO_EE_ORIGIN_ICMP6: a sock_extended_err of either tells an ICMP error, its type and code.
	soEEOriginICMP  = 2
	soEEOriginICMP6 = 3
)

// errorQueue has the kernel queue the ICMP errors about what conn, a datagram ICMP socket, sent, which it otherwise drops, as Linux delivers a datagram socket only its echo replies. It returns how the reader of conn takes them: once its read failed with the error the kernel reports of one, the func reads the queue and reports the Destination Unreachable errors in it.
func errorQueue(conn net.PacketConn, ipv6 bool) (func(report func(netflow.UnreachableCode)) error, error) {
	sc, ok := conn.(syscall.Conn)
	if !ok {
		return nil, nil
	}
	rc, err := sc.SyscallConn()
	if err != nil {
		return nil, err
	}
	level, opt := syscall.IPPROTO_IP, syscall.IP_RECVERR
	if ipv6 {
		level, opt = syscall.IPPROTO_IPV6, syscall.IPV6_RECVERR
	}
	var setErr error
	if err := rc.Control(func(fd uintptr) { setErr = syscall.SetsockoptInt(int(fd), level, opt, 1) }); err != nil {
		return nil, err
	}
	if setErr != nil {
		return nil, os.NewSyscallError("setsockopt", setErr)
	}
	return func(report func(netflow.UnreachableCode)) error { return readErrorQueue(rc, level, opt, report) }, nil
}

// readErrorQueue reads every error queued on rc without waiting, and reports each Destination Unreachable one, a control message of level and opt.
func readErrorQueue(rc syscall.RawConn, level, opt int, report func(netflow.UnreachableCode)) error {
	var (
		payload [576]byte
		oob     [256]byte
		readErr error
	)
	err := rc.Read(func(fd uintptr) bool {
		for {
			_, oobn, _, _, err := syscall.Recvmsg(int(fd), payload[:], oob[:], syscall.MSG_ERRQUEUE|syscall.MSG_DONTWAIT)
			if errors.Is(err, syscall.EINTR) {
				continue
			}
			if err != nil {
				if !errors.Is(err, syscall.EAGAIN) {
					readErr = os.NewSyscallError("recvmsg", err)
				}
				return true
			}
			messages, err := syscall.ParseSocketControlMessage(oob[:oobn])
			if err != nil {
				continue
			}
			for _, m := range messages {
				if int(m.Header.Level) != level || int(m.Header.Type) != opt {
					continue
				}
				if code, ok := extendedErrCode(m.Data); ok {
					report(code)
				}
			}
		}
	})
	if err != nil {
		return err
	}
	return readErr
}

// extendedErrCode returns the UnreachableCode of the struct sock_extended_err data, if it tells an ICMP or ICMPv6 Destination Unreachable error of a code that has one.
//
//	struct sock_extended_err { __u32 ee_errno; __u8 ee_origin; __u8 ee_type; __u8 ee_code; ... };
func extendedErrCode(data []byte) (netflow.UnreachableCode, bool) {
	if len(data) < 7 {
		return 0, false
	}
	origin, kind, code := data[4], data[5], data[6]
	switch {
	case origin == soEEOriginICMP && kind == unreachable4:
		return codeOf4(code)
	case origin == soEEOriginICMP6 && kind == unreachable6:
		return codeOf6(code)
	}
	return 0, false
}
