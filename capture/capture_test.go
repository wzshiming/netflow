package capture

import (
	"context"
	"errors"
	"log"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wzshiming/netflow"
)

var (
	target = netip.MustParseAddrPort("192.0.2.1:80")
	client = netip.MustParseAddrPort("10.0.0.2:40000")
)

// testFlow returns a flow whose accept hands out one end of a pipe, and the counts of accept and reject calls.
func testFlow() (f *Flow, accepts, rejects *atomic.Int32, peer net.Conn) {
	return testFlowRefusing(Refuse{})
}

// testFlowRefusing returns a flow as testFlow does, refused with the Drop and RejectICMP of refuse.
func testFlowRefusing(refuse Refuse) (f *Flow, accepts, rejects *atomic.Int32, peer net.Conn) {
	accepts, rejects = new(atomic.Int32), new(atomic.Int32)
	conn, peer := net.Pipe()
	refuse.Reject = func() { rejects.Add(1) }
	f = NewFlow("tcp", target, client, func() (net.Conn, error) {
		accepts.Add(1)
		return conn, nil
	}, refuse)
	return f, accepts, rejects, peer
}

func TestFlowAddresses(t *testing.T) {
	f, _, _, _ := testFlow()
	if f.Network() != "tcp" || f.Target() != target || f.Client() != client {
		t.Fatalf("flow = %s %s -> %s, want tcp %s -> %s", f.Network(), f.Client(), f.Target(), client, target)
	}
}

func TestFlowAcceptOnce(t *testing.T) {
	f, accepts, rejects, _ := testFlow()
	if _, err := f.accept(); err != nil {
		t.Fatalf("Accept = %v", err)
	}
	if _, err := f.accept(); !errors.Is(err, ErrAccepted) {
		t.Fatalf("second Accept = %v, want ErrAccepted", err)
	}
	f.reject()
	if accepts.Load() != 1 || rejects.Load() != 0 {
		t.Fatalf("accept called %d times, reject %d, want 1 and 0", accepts.Load(), rejects.Load())
	}
}

func TestFlowRejectOnce(t *testing.T) {
	f, accepts, rejects, _ := testFlow()
	f.reject()
	f.reject()
	if _, err := f.accept(); !errors.Is(err, ErrRejected) {
		t.Fatalf("Accept after Reject = %v, want ErrRejected", err)
	}
	if accepts.Load() != 0 || rejects.Load() != 1 {
		t.Fatalf("accept called %d times, reject %d, want 0 and 1", accepts.Load(), rejects.Load())
	}
}

func TestFlowAcceptErrorAnswers(t *testing.T) {
	failed := errors.New("failed")
	rejected := false
	f := NewFlow("tcp", target, client, func() (net.Conn, error) { return nil, failed }, Refuse{Reject: func() { rejected = true }})
	if _, err := f.accept(); err != failed {
		t.Fatalf("Accept = %v, want %v", err, failed)
	}
	f.reject()
	if rejected {
		t.Fatal("Reject after a failed Accept rejected the flow")
	}
	if _, err := f.accept(); !errors.Is(err, ErrRejected) {
		t.Fatalf("Accept after a failed Accept = %v, want ErrRejected", err)
	}
}

func TestServeEndsTheFlow(t *testing.T) {
	t.Run("unanswered", func(t *testing.T) {
		f, _, rejects, _ := testFlow()
		Serve(context.Background(), netflow.HandlerFunc(func(context.Context, netflow.Flow) {}), f, 0, nil)
		if rejects.Load() != 1 {
			t.Fatalf("reject called %d times, want 1", rejects.Load())
		}
	})
	t.Run("accepted", func(t *testing.T) {
		f, _, rejects, peer := testFlow()
		Serve(context.Background(), netflow.HandlerFunc(func(_ context.Context, f netflow.Flow) { netflow.Accept(f) }), f, 0, nil)
		if _, err := peer.Read(make([]byte, 1)); err == nil {
			t.Fatal("the conn of the flow is still open")
		}
		if rejects.Load() != 0 {
			t.Fatalf("reject called %d times, want 0", rejects.Load())
		}
	})
}

// logLines is a log writer that hands over every line it is written.
type logLines chan string

func (l logLines) Write(b []byte) (int, error) {
	l <- string(b)
	return len(b), nil
}

func TestServeAnswerTimeout(t *testing.T) {
	f, _, rejects, _ := testFlow()
	lines := make(logLines, 1)
	var acceptErr error
	Serve(context.Background(), netflow.HandlerFunc(func(ctx context.Context, f netflow.Flow) {
		<-ctx.Done()
		for rejects.Load() == 0 {
			time.Sleep(time.Millisecond)
		}
		_, acceptErr = netflow.Accept(f)
	}), f, 10*time.Millisecond, log.New(lines, "", 0))
	if !errors.Is(acceptErr, ErrRejected) {
		t.Fatalf("Accept after the answer timeout = %v, want ErrRejected", acceptErr)
	}
	if line := <-lines; !strings.Contains(line, "left unanswered") {
		t.Fatalf("logged %q, want the flow left unanswered", line)
	}
	if rejects.Load() != 1 {
		t.Fatalf("reject called %d times, want 1", rejects.Load())
	}
}

func TestServeAnswerTimeoutAfterAccept(t *testing.T) {
	f, _, rejects, _ := testFlow()
	Serve(context.Background(), netflow.HandlerFunc(func(ctx context.Context, f netflow.Flow) {
		netflow.Accept(f)
		select {
		case <-ctx.Done():
			t.Error("the ctx of an accepted flow ended")
		case <-time.After(50 * time.Millisecond):
		}
	}), f, 10*time.Millisecond, nil)
	if rejects.Load() != 0 {
		t.Fatalf("reject called %d times, want 0", rejects.Load())
	}
}

func TestSessionNext(t *testing.T) {
	s := NewSession(2)
	for _, p := range []string{"a", "b", "dropped"} {
		s.Deliver(Datagram{Payload: []byte(p), Target: target})
	}
	for _, want := range []string{"a", "b"} {
		d, err := s.Next()
		if err != nil || string(d.Payload) != want || d.Target != target {
			t.Fatalf("Next = %q %s, %v, want %q %s", d.Payload, d.Target, err, want, target)
		}
	}
	s.SetReadDeadline(time.Now().Add(10 * time.Millisecond))
	if _, err := s.Next(); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("Next past the deadline = %v, want os.ErrDeadlineExceeded", err)
	}
	s.SetReadDeadline(time.Time{})
	s.Deliver(Datagram{Payload: []byte("c")})
	if d, err := s.Next(); err != nil || string(d.Payload) != "c" {
		t.Fatalf("Next after clearing the deadline = %q, %v, want c", d.Payload, err)
	}
}

func TestSessionPassedDeadlineWinsOverQueued(t *testing.T) {
	s := NewSession(64)
	for range 64 {
		s.Deliver(Datagram{Payload: []byte("queued")})
	}
	s.SetDeadline(time.Now().Add(-time.Second))
	for i := range 64 {
		if _, err := s.Next(); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("Next %d past the deadline = %v, want os.ErrDeadlineExceeded", i+1, err)
		}
	}
}

func TestSessionClose(t *testing.T) {
	s := NewSession(64)
	for range 64 {
		s.Deliver(Datagram{Payload: []byte("queued")})
	}
	done := make(chan error)
	go func() {
		s.Close()
		s.Close()
		done <- nil
	}()
	<-done
	if !s.Closed() {
		t.Fatal("Closed = false after Close")
	}
	for i := range 64 {
		if _, err := s.Next(); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("Next %d after Close = %v, want net.ErrClosed", i+1, err)
		}
	}
}

func TestSessionCloseWakesNext(t *testing.T) {
	s := NewSession(1)
	got := make(chan error)
	go func() {
		_, err := s.Next()
		got <- err
	}()
	time.Sleep(10 * time.Millisecond)
	s.Close()
	if err := <-got; !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Next blocked when closed = %v, want net.ErrClosed", err)
	}
}

func TestSessionsStartOnce(t *testing.T) {
	var ss Sessions[string, int]
	starts := 0
	start := func(*Session) int { starts++; return starts }
	a, va, _, ok := ss.Session("a", start)
	if !ok || va != 1 {
		t.Fatalf("Session(a) = %d, %v, want 1, true", va, ok)
	}
	again, vagain, _, _ := ss.Session("a", start)
	if again != a || vagain != 1 || starts != 1 {
		t.Fatalf("Session(a) again started another session")
	}
	a.Close()
	if ss.Len() != 0 {
		t.Fatalf("Len after Close = %d, want 0", ss.Len())
	}
	if b, vb, _, _ := ss.Session("a", start); b == a || vb != 2 {
		t.Fatal("Session(a) after Close returned the closed session")
	}
}

func TestSessionsEvictIdlest(t *testing.T) {
	ss := Sessions[string, struct{}]{Max: 2}
	start := func(*Session) struct{} { return struct{}{} }
	a, _, _, _ := ss.Session("a", start)
	b, _, _, _ := ss.Session("b", start)
	a.Deliver(Datagram{})
	b.Deliver(Datagram{})
	a.Touch()
	c, _, evicted, _ := ss.Session("c", start)
	if !evicted || !b.Closed() || a.Closed() || c.Closed() {
		t.Fatalf("starting a third session of two at most: evicted %v, closed a %v, b %v, c %v; want b alone ended", evicted, a.Closed(), b.Closed(), c.Closed())
	}
	if ss.Len() != 2 {
		t.Fatalf("Len = %d, want 2", ss.Len())
	}
	// The closed session leaves its successor alone.
	b.Close()
	if _, _, evicted, _ := ss.Session("a", start); evicted {
		t.Fatal("a live session was taken for a new one")
	}
}

func TestSessionsStop(t *testing.T) {
	var ss Sessions[string, struct{}]
	a, _, _, _ := ss.Session("a", func(*Session) struct{} { return struct{}{} })
	ss.Stop()
	if !a.Closed() {
		t.Fatal("Stop left a session open")
	}
	if _, _, _, ok := ss.Session("b", func(*Session) struct{} { t.Fatal("a session started after Stop"); return struct{}{} }); ok {
		t.Fatal("Session after Stop = ok")
	}
	ss.Reset()
	if _, _, _, ok := ss.Session("b", func(*Session) struct{} { return struct{}{} }); !ok {
		t.Fatal("Session after Reset = !ok")
	}
	n := 0
	for range ss.All() {
		n++
	}
	if n != 1 {
		t.Fatalf("All yielded %d sessions, want 1", n)
	}
}

func TestServeAnswerTimeoutWithANilLogger(t *testing.T) {
	f, _, rejects, _ := testFlow()
	// A nil *log.Logger logs nothing, as a nil Logger does, rather than panic.
	Serve(context.Background(), netflow.HandlerFunc(func(ctx context.Context, _ netflow.Flow) {
		<-ctx.Done()
	}), f, 10*time.Millisecond, (*log.Logger)(nil))
	if rejects.Load() != 1 {
		t.Fatalf("reject called %d times, want 1", rejects.Load())
	}
}

func TestNewFlowWithoutRejectPanics(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("NewFlow without a Reject did not panic")
		}
	}()
	NewFlow("tcp", target, client, nil, Refuse{Drop: func() {}})
}

func TestFlowDropAndRejectICMPRejectWithoutTheirOwn(t *testing.T) {
	for name, refuse := range map[string]func(*Flow){
		"Drop":       (*Flow).drop,
		"RejectICMP": func(f *Flow) { f.rejectICMP(netflow.Unreachable(netflow.PortUnreachable)) },
	} {
		t.Run(name, func(t *testing.T) {
			f, _, rejects, _ := testFlow()
			refuse(f)
			if rejects.Load() != 1 {
				t.Fatalf("reject called %d times, want 1", rejects.Load())
			}
		})
	}
}

func TestFlowDropOnce(t *testing.T) {
	var drops atomic.Int32
	f, accepts, rejects, _ := testFlowRefusing(Refuse{Drop: func() { drops.Add(1) }})
	f.drop()
	f.drop()
	f.reject()
	if _, err := f.accept(); !errors.Is(err, ErrRejected) {
		t.Fatalf("Accept after Drop = %v, want ErrRejected", err)
	}
	if drops.Load() != 1 || accepts.Load() != 0 || rejects.Load() != 0 {
		t.Fatalf("drop called %d times, accept %d, reject %d; want 1, 0, 0", drops.Load(), accepts.Load(), rejects.Load())
	}
}

func TestFlowRejectICMPOnce(t *testing.T) {
	var errs []netflow.ICMPError
	f, _, rejects, _ := testFlowRefusing(Refuse{RejectICMP: func(e netflow.ICMPError) { errs = append(errs, e) }})
	f.rejectICMP(netflow.Unreachable(netflow.AdminProhibited))
	f.rejectICMP(netflow.TimeExceeded())
	f.drop()
	if _, err := f.accept(); !errors.Is(err, ErrRejected) {
		t.Fatalf("Accept after RejectICMP = %v, want ErrRejected", err)
	}
	if len(errs) != 1 || errs[0] != netflow.Unreachable(netflow.AdminProhibited) || rejects.Load() != 0 {
		t.Fatalf("RejectICMP called with %v, reject %d times; want [unreachable (prohibited)], 0", errs, rejects.Load())
	}
}

func TestFlowRejectICMPRejectsAnErrorItsICMPCannotTell(t *testing.T) {
	v6 := netip.MustParseAddrPort("[fd00::2]:40000")
	for name, tt := range map[string]struct {
		client netip.AddrPort
		e      netflow.ICMPError
	}{
		"no error":                  {client, netflow.ICMPError{}},
		"an unknown code":           {client, netflow.Unreachable(0)},
		"an mtu past 16 bits":       {client, netflow.PacketTooBig(1 << 16)},
		"an mtu below IPv6's least": {v6, netflow.PacketTooBig(1000)},
	} {
		t.Run(name, func(t *testing.T) {
			called, rejected := false, false
			f := NewFlow("udp", target, tt.client, nil, Refuse{Reject: func() { rejected = true }, RejectICMP: func(netflow.ICMPError) { called = true }})
			f.rejectICMP(tt.e)
			if called || !rejected {
				t.Fatalf("RejectICMP of %v called %v, rejected %v; want false, true", tt.e, called, rejected)
			}
		})
	}
}

func TestFlowNotRefusedAfterAccept(t *testing.T) {
	dropped, icmp := false, false
	f, _, rejects, _ := testFlowRefusing(Refuse{
		Drop:       func() { dropped = true },
		RejectICMP: func(netflow.ICMPError) { icmp = true },
	})
	f.accept()
	f.drop()
	f.rejectICMP(netflow.Unreachable(netflow.PortUnreachable))
	if dropped || icmp || rejects.Load() != 0 {
		t.Fatalf("after Accept: dropped %v, rejected with an ICMP error %v, rejected %d times", dropped, icmp, rejects.Load())
	}
}

// lingerConn is a conn with SetLinger, as a *net.TCPConn has, recording the linger set.
type lingerConn struct {
	net.Conn
	linger atomic.Int32
}

func (c *lingerConn) SetLinger(sec int) error {
	c.linger.Store(int32(sec) + 1)
	return nil
}

// isFlowOf tells by network whether a flow is the flow of that network.
var isFlowOf = map[string]func(netflow.Flow) bool{
	"tcp":  func(f netflow.Flow) bool { _, ok := f.(netflow.TCPFlow); return ok },
	"udp":  func(f netflow.Flow) bool { _, ok := f.(netflow.UDPFlow); return ok },
	"icmp": func(f netflow.Flow) bool { _, ok := f.(netflow.ICMPFlow); return ok },
}

func TestServedIsTheFlowOfItsNetworkAlone(t *testing.T) {
	for network := range isFlowOf {
		served := NewFlow(network, target, client, nil, Refuse{Reject: func() {}}).Served()
		if served.Network() != network || served.Target() != target || served.Client() != client {
			t.Errorf("Served() of a %s flow is of %s %s -> %s", network, served.Network(), served.Client(), served.Target())
		}
		for other, is := range isFlowOf {
			if is(served) != (other == network) {
				t.Errorf("Served() of a %s flow, a %T: is a flow of %s %v", network, served, other, is(served))
			}
		}
	}
}

func TestServedAnswersAsTheFlow(t *testing.T) {
	f, accepts, rejects, _ := testFlow()
	served := f.Served()
	served.Reject()
	if _, err := served.(netflow.TCPFlow).AcceptTCP(); !errors.Is(err, ErrRejected) {
		t.Fatalf("AcceptTCP after Reject = %v, want ErrRejected", err)
	}
	if _, err := f.accept(); !errors.Is(err, ErrRejected) {
		t.Fatalf("Accept of the flow after the Reject of Served = %v, want ErrRejected", err)
	}
	if accepts.Load() != 0 || rejects.Load() != 1 {
		t.Fatalf("accept called %d times, reject %d, want 0 and 1", accepts.Load(), rejects.Load())
	}
}

func TestServeServesTheFlowOfItsNetwork(t *testing.T) {
	f, _, _, _ := testFlow()
	var ok bool
	Serve(context.Background(), netflow.HandlerFunc(func(_ context.Context, f netflow.Flow) {
		_, ok = f.(netflow.TCPFlow)
	}), f, 0, nil)
	if !ok {
		t.Fatal("the handler was not served a netflow.TCPFlow")
	}
}

func TestAcceptTCPGivesAConnTheMethodsItLacks(t *testing.T) {
	conn, peer := net.Pipe()
	defer peer.Close()
	lc := &lingerConn{Conn: conn}
	f := NewFlow("tcp", target, client, func() (net.Conn, error) { return lc, nil }, Refuse{Reject: func() {}})
	tc, err := f.Served().(netflow.TCPFlow).AcceptTCP()
	if err != nil {
		t.Fatalf("AcceptTCP = %v", err)
	}
	if err := tc.CloseWrite(); !errors.Is(err, errors.ErrUnsupported) {
		t.Fatalf("CloseWrite of a conn without one = %v, want errors.ErrUnsupported", err)
	}
	tc.Reset()
	if lc.linger.Load() != 1 {
		t.Fatalf("Reset set the linger to %d, want 0", lc.linger.Load()-1)
	}
	if _, err := peer.Read(make([]byte, 1)); err == nil {
		t.Fatal("Reset left the conn open")
	}
}

func TestAcceptTCPHandsOutATCPConnAsItIs(t *testing.T) {
	var tc netflow.TCPConn = struct{ netflow.TCPConn }{}
	f := NewFlow("tcp", target, client, func() (net.Conn, error) { return tc, nil }, Refuse{Reject: func() {}})
	got, err := f.Served().(netflow.TCPFlow).AcceptTCP()
	if err != nil || got != tc {
		t.Fatalf("AcceptTCP = %v, %v; want the conn of accept", got, err)
	}
}

func TestAcceptUDPOfAConnThatIsNoPacketConnFails(t *testing.T) {
	conn, peer := net.Pipe()
	defer peer.Close()
	f := NewFlow("udp", target, client, func() (net.Conn, error) { return conn, nil }, Refuse{Reject: func() {}})
	if _, err := f.Served().(netflow.UDPFlow).AcceptUDP(); err == nil {
		t.Fatal("AcceptUDP of a conn that is no net.PacketConn succeeded")
	}
	if _, err := peer.Read(make([]byte, 1)); err == nil {
		t.Fatal("the conn was left open")
	}
}

func TestAcceptICMPGivesAConnAWriteICMPThatIsUnsupported(t *testing.T) {
	conn, peer := net.Pipe()
	defer peer.Close()
	f := NewFlow("icmp", target, client, func() (net.Conn, error) { return conn, nil }, Refuse{Reject: func() {}})
	ic, err := f.Served().(netflow.ICMPFlow).AcceptICMP()
	if err != nil {
		t.Fatalf("AcceptICMP = %v", err)
	}
	if err := ic.WriteICMP(netflow.Unreachable(netflow.HostUnreachable)); !errors.Is(err, errors.ErrUnsupported) {
		t.Fatalf("WriteICMP = %v, want errors.ErrUnsupported", err)
	}
}

func TestPacketConnWriteICMPTo(t *testing.T) {
	type sent struct {
		target netip.AddrPort
		e      netflow.ICMPError
	}
	var got []sent
	conn := &PacketConn{Session: NewSession(0), Client: client, Target: target}
	if err := conn.WriteICMPTo(netflow.Unreachable(netflow.PortUnreachable), target); !errors.Is(err, errors.ErrUnsupported) {
		t.Fatalf("WriteICMPTo without SendICMP = %v, want errors.ErrUnsupported", err)
	}
	conn.SendICMP = func(e netflow.ICMPError, target netip.AddrPort) error {
		got = append(got, sent{target, e})
		return nil
	}
	mapped := netip.AddrPortFrom(netip.AddrFrom16(target.Addr().As16()), target.Port())
	if err := conn.WriteICMPTo(netflow.Unreachable(netflow.PortUnreachable), mapped); err != nil {
		t.Fatalf("WriteICMPTo = %v", err)
	}
	if err := conn.WriteICMPTo(netflow.Unreachable(0), target); err == nil {
		t.Fatal("WriteICMPTo of an unknown code succeeded")
	}
	conn.Close()
	if err := conn.WriteICMPTo(netflow.Unreachable(netflow.HostUnreachable), target); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("WriteICMPTo once closed = %v, want net.ErrClosed", err)
	}
	if len(got) != 1 || got[0] != (sent{target, netflow.Unreachable(netflow.PortUnreachable)}) {
		t.Fatalf("SendICMP called with %v, want once with %v unreachable (port)", got, target)
	}
}

func TestAccepted(t *testing.T) {
	outer, _, _, _ := testFlow()
	conn, peer := net.Pipe()
	defer peer.Close()
	var rejects atomic.Int32
	f := Accepted(outer.Served(), conn, func() { rejects.Add(1) })
	if f.Network() != "tcp" || f.Target() != target || f.Client() != client {
		t.Fatalf("flow = %s %s -> %s, want tcp %s -> %s", f.Network(), f.Client(), f.Target(), client, target)
	}
	got, err := netflow.Accept(f)
	if err != nil || got != conn {
		t.Fatalf("Accept = %v, %v; want the conn", got, err)
	}
	f.Reject()
	if rejects.Load() != 0 {
		t.Fatal("Reject after Accept called reject")
	}

	f = Accepted(outer.Served(), conn, func() { rejects.Add(1) })
	tf, ok := netflow.AsTCP(f)
	if !ok {
		t.Fatalf("Accepted of a tcp flow is %T, no TCPFlow", f)
	}
	tf.Drop()
	if rejects.Load() != 1 {
		t.Fatalf("Drop called reject %d times, want 1", rejects.Load())
	}
	if _, err := tf.AcceptTCP(); !errors.Is(err, ErrRejected) {
		t.Fatalf("AcceptTCP after Drop = %v, want ErrRejected", err)
	}
}

func TestSessionWaitRead(t *testing.T) {
	s := NewSession(4)
	waited := make(chan error, 1)
	go func() { waited <- s.WaitRead() }()
	select {
	case err := <-waited:
		t.Fatalf("WaitRead = %v with nothing queued", err)
	case <-time.After(20 * time.Millisecond):
	}
	s.Deliver(Datagram{Payload: []byte("a")})
	if err := <-waited; err != nil {
		t.Fatalf("WaitRead once a datagram was queued = %v", err)
	}
	// The datagram is left for Next.
	if err := s.WaitRead(); err != nil {
		t.Fatalf("WaitRead with a datagram queued = %v", err)
	}
	if d, err := s.Next(); err != nil || string(d.Payload) != "a" {
		t.Fatalf("Next = %q, %v; want a", d.Payload, err)
	}
	s.SetReadDeadline(time.Now().Add(10 * time.Millisecond))
	if err := s.WaitRead(); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("WaitRead past the deadline = %v, want os.ErrDeadlineExceeded", err)
	}
	s.SetReadDeadline(time.Time{})
	go func() { waited <- s.WaitRead() }()
	time.Sleep(10 * time.Millisecond)
	s.Close()
	if err := <-waited; !errors.Is(err, net.ErrClosed) {
		t.Fatalf("WaitRead once closed = %v, want net.ErrClosed", err)
	}
}
