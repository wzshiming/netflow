// Package flowlog logs the flows a [netflow.Handler] serves, and the dials and
// listens that fail for them.
//
// Wrap a handler, usually the [netflow.ServeMux], with [Handler], and the
// functions the handlers dial and listen with in [DialContext] and
// [ListenPacket]:
//
//	mux := netflow.NewServeMux()
//	mux.Handle("tcp", "", &tcp.Handler{
//		DialContext: flowlog.DialContext(d.DialContext, nil),
//	})
//	h := flowlog.Handler(mux, nil)
package flowlog

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/internal/addrport"
	"github.com/wzshiming/netflow/internal/connwrap"
)

// A Logger prints what flowlog logs, as a [*log.Logger] does: flowlog calls
// Println once a line, with the line, formatted and without its newline, as its
// only value.
//
// Give one of another log package, or one that sends the lines elsewhere, with
// an adapter:
//
//	logger := flowlog.LoggerFunc(func(v ...any) {
//		slog.Info(fmt.Sprint(v...))
//	})
type Logger interface {
	Println(v ...any)
}

// The LoggerFunc type is an adapter to allow the use of ordinary functions as
// a [Logger]. If f is a function with the appropriate signature, LoggerFunc(f)
// is a Logger that calls f.
type LoggerFunc func(v ...any)

// Println calls f(v...).
func (f LoggerFunc) Println(v ...any) { f(v...) }

// OrDefault returns logger, or [log.Default] if logger is nil or a nil
// [*log.Logger], whose methods would panic: what flowlog logs with in place of
// the Logger it was given.
func OrDefault(logger Logger) Logger {
	if l, ok := logger.(*log.Logger); logger == nil || ok && l == nil {
		return log.Default()
	}
	return logger
}

// logFailure logs err as the failure of a dial or listen of network and address for the client ctx carries.
func logFailure(ctx context.Context, logger Logger, network, address string, err error) {
	client := "unknown"
	if addr := netflow.ClientAddr(ctx); addr != nil {
		client = addr.String()
	}
	logger.Println(fmt.Sprintf("%s -> %s %s%s: %v", client, network, address, domainSuffix(ctx), err))
}

// domainSuffix returns " (domain)" for the domain ctx carries, as [netflow.Domain] returns it, or "" if it carries none.
func domainSuffix(ctx context.Context) string {
	if domain := netflow.Domain(ctx); domain != "" {
		return " (" + domain + ")"
	}
	return ""
}

// DialContext returns a function that dials with dial and logs each dial that
// fails with logger, with the client it was for, which [netflow.ClientAddr]
// returns for its ctx, and the domain, which [netflow.Domain] returns for it,
// if it carries one. If dial is nil, the zero [net.Dialer] dials; if logger
// is nil, [log.Default] is used.
func DialContext(dial netflow.DialFunc, logger Logger) netflow.DialFunc {
	dial = connwrap.DialOrZero(dial)
	logger = OrDefault(logger)
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		conn, err := dial(ctx, network, address)
		if err != nil {
			logFailure(ctx, logger, network, address, err)
		}
		return conn, err
	}
}

// ListenPacket returns a function that opens a packet socket with listen and
// logs each listen that fails with logger, with the client it was for, which
// [netflow.ClientAddr] returns for its ctx. If listen is nil, the zero
// [net.ListenConfig] listens; if logger is nil, [log.Default] is used.
func ListenPacket(listen netflow.ListenPacketFunc, logger Logger) netflow.ListenPacketFunc {
	listen = connwrap.ListenPacketOrZero(listen)
	logger = OrDefault(logger)
	return func(ctx context.Context, network, address string) (net.PacketConn, error) {
		pc, err := listen(ctx, network, address)
		if err != nil {
			logFailure(ctx, logger, network, address, err)
		}
		return pc, err
	}
}

// Handler returns a handler that serves each flow with next and logs it with
// logger, or with [log.Default] if logger is nil. It logs a flow as it starts,
// each further target a UDP session sends to, and the flow as it ends, either
// refused, as "rejected", "dropped" or "unreachable (port)" and the like, or
// with the bytes it carried each way and how long it lasted.
//
// A flow whose ctx carries a domain, as [netflow.Domain] returns it, is logged
// with the domain after its target:
//
//	192.168.1.2:40000 -> tcp 93.184.216.34:443 (example.com)
//
// For its flows to be logged with the domain a handler of package sniff finds,
// that handler serves the one Handler returns:
//
//	h := &sniff.Handler{Handler: flowlog.Handler(mux, logger)}
//
// A further target is logged once for as long as its session remembers it,
// which it does of the 1024 it sent to last at least; an IPv4-mapped target is
// logged as its IPv4 one.
func Handler(next netflow.Handler, logger Logger) netflow.Handler {
	logger = OrDefault(logger)
	return netflow.HandlerFunc(func(ctx context.Context, f netflow.Flow) {
		lf := &logFlow{Flow: f, logger: logger, start: time.Now()}
		if f.Network() == "icmp" {
			// Neither end of an echo session has a port.
			lf.name = fmt.Sprintf("%s -> icmp %s", f.Client().Addr(), f.Target().Addr())
		} else {
			lf.name = fmt.Sprintf("%s -> %s %s", f.Client(), f.Network(), f.Target())
		}
		lf.name += domainSuffix(ctx)
		logger.Println(lf.name)
		next.ServeFlow(ctx, lf.served())
		lf.end()
	})
}

var (
	_ netflow.TCPFlow  = logTCPFlow{}
	_ netflow.UDPFlow  = logUDPFlow{}
	_ netflow.ICMPFlow = logICMPFlow{}
)

// logFlow is a flow that counts the bytes of its accepted conn, and keeps how its handler refused it.
type logFlow struct {
	netflow.Flow
	// name is the flow as its log lines begin: its client, network and target.
	name   string
	logger Logger
	start  time.Time

	mu   sync.Mutex
	conn *logConn
	// refusal is how the handler first refused the flow, as its last log line ends; "" if it did not.
	refusal string
}

// Reject rejects the flow.
func (f *logFlow) Reject() {
	f.refused("rejected")
	f.Flow.Reject()
}

// refused keeps how the handler refused the flow, unless it accepted or refused it before.
func (f *logFlow) refused(how string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.conn == nil && f.refusal == "" {
		f.refusal = how
	}
}

// served returns f as the flow of its network it wraps, a netflow.TCPFlow, UDPFlow or ICMPFlow, whose accept counts the bytes of its conn and whose refusals are logged.
func (f *logFlow) served() netflow.Flow {
	switch f.Network() {
	case "tcp":
		if tf, ok := f.Flow.(netflow.TCPFlow); ok {
			return logTCPFlow{f, tf}
		}
	case "udp":
		if uf, ok := f.Flow.(netflow.UDPFlow); ok {
			return logUDPFlow{f, uf}
		}
	case "icmp":
		if icmpFlow, ok := f.Flow.(netflow.ICMPFlow); ok {
			return logICMPFlow{f, icmpFlow}
		}
	}
	return f
}

// count returns conn counting its bytes, the conn whose bytes the flow is logged with.
func (f *logFlow) count(conn net.Conn) *logConn {
	lc := &logConn{Conn: connwrap.Conn{Conn: conn}}
	f.mu.Lock()
	f.conn = lc
	f.mu.Unlock()
	return lc
}

// countPackets returns conn, a session whose datagrams pc reads and writes, counting its bytes and logging each further target the client sends to.
func (f *logFlow) countPackets(conn net.Conn, pc net.PacketConn) *logPacketConn {
	return &logPacketConn{logConn: f.count(conn), pc: pc, logger: f.logger, client: f.Client(), seen: map[netip.AddrPort]struct{}{addrport.Unmap(f.Target()): {}}}
}

// logTCPFlow is a logFlow of a netflow.TCPFlow.
type logTCPFlow struct {
	*logFlow
	tcp netflow.TCPFlow
}

// AcceptTCP returns the flow's conn counting its bytes, passing its CloseWrite and Reset on.
func (f logTCPFlow) AcceptTCP() (netflow.TCPConn, error) {
	conn, err := f.tcp.AcceptTCP()
	if err != nil {
		return nil, err
	}
	return f.count(conn), nil
}

// Drop drops the flow.
func (f logTCPFlow) Drop() {
	f.refused("dropped")
	f.tcp.Drop()
}

// Unreachable refuses the flow with an ICMP error of code.
func (f logTCPFlow) Unreachable(code netflow.UnreachableCode) {
	f.unreachable(code, f.tcp.Unreachable)
}

// logUDPFlow is a logFlow of a netflow.UDPFlow.
type logUDPFlow struct {
	*logFlow
	udp netflow.UDPFlow
}

// AcceptUDP returns the flow's conn counting its bytes and logging each further target the client sends to, passing its Unreachable on.
func (f logUDPFlow) AcceptUDP() (netflow.UDPConn, error) {
	conn, err := f.udp.AcceptUDP()
	if err != nil {
		return nil, err
	}
	return f.countPackets(conn, conn), nil
}

// Unreachable refuses the flow with an ICMP error of code.
func (f logUDPFlow) Unreachable(code netflow.UnreachableCode) {
	f.unreachable(code, f.udp.Unreachable)
}

// logICMPFlow is a logFlow of a netflow.ICMPFlow.
type logICMPFlow struct {
	*logFlow
	icmp netflow.ICMPFlow
}

// AcceptICMP returns the flow's conn counting its bytes, passing its Unreachable on.
func (f logICMPFlow) AcceptICMP() (netflow.ICMPConn, error) {
	conn, err := f.icmp.AcceptICMP()
	if err != nil {
		return nil, err
	}
	return logICMPConn{f.count(conn), conn}, nil
}

// Unreachable refuses the flow with an ICMP error of code.
func (f logICMPFlow) Unreachable(code netflow.UnreachableCode) {
	f.unreachable(code, f.icmp.Unreachable)
}

// unreachable refuses the flow with refuse and code, as its Unreachable.
func (f *logFlow) unreachable(code netflow.UnreachableCode, refuse func(netflow.UnreachableCode)) {
	f.refused("unreachable (" + code.String() + ")")
	refuse(code)
}

// logICMPConn is the conn of an ICMP echo session counting its bytes.
type logICMPConn struct {
	*logConn
	icmp netflow.ICMPConn
}

// Unreachable sends the client an ICMP error with the Unreachable of the conn it wraps.
func (c logICMPConn) Unreachable(code netflow.UnreachableCode) error {
	return c.icmp.Unreachable(code)
}

// end logs how the flow ended, once its handler returned: one never accepted was refused as its handler refused it, or else rejected by what serves the flows.
func (f *logFlow) end() {
	f.mu.Lock()
	conn, refusal := f.conn, f.refusal
	f.mu.Unlock()
	if conn == nil {
		if refusal == "" {
			refusal = "rejected"
		}
		f.logger.Println(f.name + " " + refusal)
		return
	}
	f.logger.Println(fmt.Sprintf("%s closed: read %d, written %d bytes in %s",
		f.name, conn.read.Load(), conn.written.Load(), time.Since(f.start).Round(time.Millisecond)))
}

// logConn is a flow's conn counting the bytes it carries, named as a conn to the target sees them: read is what the client was sent, written what it sent. It passes its half-closes on, and tells a relay the conn it wraps, as a [connwrap.Conn] does.
type logConn struct {
	connwrap.Conn
	read, written atomic.Int64
}

func (c *logConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.written.Add(int64(n))
	return n, err
}

func (c *logConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	c.read.Add(int64(n))
	return n, err
}

// ReadFrom writes what r reads to the client as the ReadFrom of a [connwrap.Conn] does, in the kernel where it can, and the count is added once the copy returns.
func (c *logConn) ReadFrom(r io.Reader) (int64, error) {
	n, err := c.Conn.ReadFrom(r)
	c.read.Add(n)
	return n, err
}

// WriteTo writes what the client sends to w, see ReadFrom.
func (c *logConn) WriteTo(w io.Writer) (int64, error) {
	n, err := c.Conn.WriteTo(w)
	c.written.Add(n)
	return n, err
}

// maxSeen is how many targets a logPacketConn remembers having logged.
const maxSeen = 1024

// logPacketConn is the conn of a UDP session, which also logs each target its client first sends to after the flow's own.
type logPacketConn struct {
	*logConn
	pc     net.PacketConn
	logger Logger
	client netip.AddrPort
	mu     sync.Mutex
	// seen holds the targets logged, an IPv4-mapped one as IPv4, and no more than maxSeen: one more has them all forgotten, so that a session sending to targets without end holds no more, and each is then logged anew at its next datagram.
	seen map[netip.AddrPort]struct{}
}

// targetOf returns the target that addr, which the ReadFrom of a session returned, names; ok is false if it names none.
func targetOf(addr net.Addr) (target netip.AddrPort, ok bool) {
	switch addr := addr.(type) {
	case nil:
		return netip.AddrPort{}, false
	case *net.UDPAddr:
		// Without the String of addr, which every datagram would otherwise pay for.
		target = addr.AddrPort()
	default:
		target, _ = netip.ParseAddrPort(addr.String())
	}
	return addrport.Unmap(target), target.IsValid()
}

func (c *logPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	n, addr, err := c.pc.ReadFrom(b)
	c.written.Add(int64(n))
	if target, ok := targetOf(addr); err == nil && ok {
		c.mu.Lock()
		_, seen := c.seen[target]
		if !seen {
			if len(c.seen) >= maxSeen {
				clear(c.seen)
			}
			c.seen[target] = struct{}{}
		}
		c.mu.Unlock()
		if !seen {
			c.logger.Println(fmt.Sprintf("%s -> udp %s", c.client, target))
		}
	}
	return n, addr, err
}

// Unreachable sends the client an ICMP error with the Unreachable of the session it wraps, if it has one.
func (c *logPacketConn) Unreachable(target netip.AddrPort, code netflow.UnreachableCode) error {
	if uc, ok := c.pc.(netflow.UDPConn); ok {
		return uc.Unreachable(target, code)
	}
	return errors.ErrUnsupported
}

func (c *logPacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	n, err := c.pc.WriteTo(b, addr)
	c.read.Add(int64(n))
	return n, err
}
