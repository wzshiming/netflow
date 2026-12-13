package icmp

import (
	"encoding/binary"
	"errors"
	"net"
	"os"
	"syscall"

	"github.com/wzshiming/netflow"
)

const (
	// soEEOriginLocal, soEEOriginICMP and soEEOriginICMP6 are Linux's SO_EE_ORIGIN_LOCAL, SO_EE_ORIGIN_ICMP and SO_EE_ORIGIN_ICMP6: a sock_extended_err of either of the last two tells an ICMP error, its type and code, and of the first an error of the machine itself.
	soEEOriginLocal = 1
	soEEOriginICMP  = 2
	soEEOriginICMP6 = 3
)

// errorQueue has the kernel queue the ICMP errors about what conn, a datagram ICMP socket, sent, which it otherwise drops, as Linux delivers a datagram socket only its echo replies. It returns how the reader of conn takes them: once its read failed with the error the kernel reports of one, the func reads the queue and reports the errors in it that a [netflow.ICMPError] tells.
func errorQueue(conn net.PacketConn, ipv6 bool) (func(report func(netflow.ICMPError)) error, error) {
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
	return func(report func(netflow.ICMPError)) error { return readErrorQueue(rc, level, opt, report) }, nil
}

// readErrorQueue reads every error queued on rc without waiting, and reports each one a control message of level and opt tells that a netflow.ICMPError tells.
func readErrorQueue(rc syscall.RawConn, level, opt int, report func(netflow.ICMPError)) error {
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
				if e, ok := extendedErr(m.Data); ok {
					report(e)
				}
			}
		}
	})
	if err != nil {
		return err
	}
	return readErr
}

// extendedErr returns the ICMPError the struct sock_extended_err data tells: an ICMP or ICMPv6 error, of its type and code, and of an MTU in ee_info for a Packet Too Big one, or an EMSGSIZE of the machine itself, of the MTU of its route in ee_info, for a request it could not send whole.
//
//	struct sock_extended_err { __u32 ee_errno; __u8 ee_origin; __u8 ee_type; __u8 ee_code; __u8 ee_pad; __u32 ee_info; __u32 ee_data; };
func extendedErr(data []byte) (netflow.ICMPError, bool) {
	if len(data) < 12 {
		return netflow.ICMPError{}, false
	}
	errno, origin, kind, code, info := syscall.Errno(binary.NativeEndian.Uint32(data)), data[4], data[5], data[6], binary.NativeEndian.Uint32(data[8:])
	switch origin {
	case soEEOriginICMP:
		return netflow.ParseICMPv4(kind, code, info)
	case soEEOriginICMP6:
		return netflow.ParseICMPv6(kind, code, info)
	case soEEOriginLocal:
		if errno == syscall.EMSGSIZE && info != 0 {
			return netflow.PacketTooBig(info), true
		}
	}
	return netflow.ICMPError{}, false
}
