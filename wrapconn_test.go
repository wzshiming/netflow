package netflow_test

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/datagram"
	"github.com/wzshiming/netflow/flowtest"
)

var (
	wrapTarget = netip.MustParseAddrPort("192.0.2.1:443")
	wrapClient = netip.MustParseAddrPort("10.0.0.2:40000")
)

// wrapRecorder wraps conns, keeping each wrapper it returned.
type wrapRecorder struct {
	// packet has the wrappers of the conns that are net.PacketConns be ones too.
	packet bool

	mu       sync.Mutex
	wrappers []*recordingConn
	// flows are the flows wrap was called with, one for each wrapper.
	flows []netflow.Flow
}

func (r *wrapRecorder) wrap(f netflow.Flow, c net.Conn) net.Conn {
	w := &recordingConn{Conn: c}
	r.mu.Lock()
	r.wrappers = append(r.wrappers, w)
	r.flows = append(r.flows, f)
	r.mu.Unlock()
	if pc, ok := c.(net.PacketConn); ok && r.packet {
		return &recordingPacketConn{recordingConn: w, pc: pc}
	}
	return w
}

func (r *wrapRecorder) all() []*recordingConn {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]*recordingConn(nil), r.wrappers...)
}

// recordingConn is a wrapper that counts the writes and closes passed through it.
type recordingConn struct {
	net.Conn

	mu             sync.Mutex
	writes, closes int
}

func (c *recordingConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	c.writes++
	c.mu.Unlock()
	return c.Conn.Write(b)
}

func (c *recordingConn) Close() error {
	c.mu.Lock()
	c.closes++
	c.mu.Unlock()
	return c.Conn.Close()
}

func (c *recordingConn) counts() (writes, closes int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.writes, c.closes
}

// recordingPacketConn is a recordingConn of a UDP session that counts the datagrams it sends as writes.
type recordingPacketConn struct {
	*recordingConn
	pc net.PacketConn
}

func (c *recordingPacketConn) ReadFrom(b []byte) (int, net.Addr, error) { return c.pc.ReadFrom(b) }

func (c *recordingPacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	c.mu.Lock()
	c.writes++
	c.mu.Unlock()
	return c.pc.WriteTo(b, addr)
}

// halfClosingConn is the conn of a TCP flow that records its CloseWrite and Reset.
type halfClosingConn struct {
	net.Conn

	mu                 sync.Mutex
	closedWrite, reset bool
}

func (c *halfClosingConn) CloseWrite() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closedWrite = true
	return nil
}

func (c *halfClosingConn) Reset() error {
	c.mu.Lock()
	c.reset = true
	c.mu.Unlock()
	return c.Conn.Close()
}

func TestWrapConnHandlerWrapsTheConnOfEachAcceptedFlowOnce(t *testing.T) {
	for _, network := range []string{"tcp", "udp", "icmp"} {
		t.Run(network, func(t *testing.T) {
			var conn net.Conn
			var peer net.Conn
			if network == "udp" {
				conn = flowtest.NewSession(wrapClient, wrapTarget)
			} else {
				conn, peer = net.Pipe()
				defer peer.Close()
				go func() {
					buf := make([]byte, 16)
					for {
						if _, err := peer.Read(buf); err != nil {
							return
						}
					}
				}()
			}
			f := flowtest.NewFlow(network, wrapTarget, wrapClient, conn)
			wraps := &wrapRecorder{}
			var served netflow.Flow
			netflow.WrapConnHandler(netflow.HandlerFunc(func(_ context.Context, f netflow.Flow) {
				served = f
				c, err := netflow.Accept(f)
				if err != nil {
					t.Errorf("Accept: %v", err)
					return
				}
				c.Write([]byte("x"))
				c.Close()
			}), wraps.wrap).ServeFlow(context.Background(), f)
			if served.Network() != network || served.Target() != wrapTarget || served.Client() != wrapClient {
				t.Errorf("served %s %s -> %s, want %s %s -> %s", served.Network(), served.Client(), served.Target(), network, wrapClient, wrapTarget)
			}
			if _, ok := netflow.AsTCP(served); ok != (network == "tcp") {
				t.Errorf("served flow is a TCPFlow: %v, want %v", ok, network == "tcp")
			}
			if _, ok := netflow.AsUDP(served); ok != (network == "udp") {
				t.Errorf("served flow is a UDPFlow: %v, want %v", ok, network == "udp")
			}
			if _, ok := netflow.AsICMP(served); ok != (network == "icmp") {
				t.Errorf("served flow is an ICMPFlow: %v, want %v", ok, network == "icmp")
			}
			wrapped := wraps.all()
			if len(wrapped) != 1 {
				t.Fatalf("wrapped %d conns, want 1", len(wrapped))
			}
			wraps.mu.Lock()
			wrappedFlow := wraps.flows[0]
			wraps.mu.Unlock()
			if wrappedFlow.Network() != network || wrappedFlow.Target() != wrapTarget || wrappedFlow.Client() != wrapClient {
				t.Errorf("wrap was given the flow %s %s -> %s, want the %s flow %s -> %s", wrappedFlow.Network(), wrappedFlow.Client(), wrappedFlow.Target(), network, wrapClient, wrapTarget)
			}
			if writes, closes := wrapped[0].counts(); writes != 1 || closes != 1 {
				t.Errorf("the wrapper saw %d writes and %d closes, want the handler's 1 of each", writes, closes)
			}
		})
	}
}

func TestWrapConnHandlerWrapsNothingOfARefusedFlow(t *testing.T) {
	f := flowtest.NewFlow("tcp", wrapTarget, wrapClient, nil)
	wraps := &wrapRecorder{}
	netflow.WrapConnHandler(netflow.RejectHandler(), wraps.wrap).ServeFlow(context.Background(), f)
	if !f.Rejected() || len(wraps.all()) != 0 {
		t.Errorf("rejected: %v, wrapped %d conns; want the flow rejected and nothing wrapped", f.Rejected(), len(wraps.all()))
	}
	dropped := flowtest.NewFlow("tcp", wrapTarget, wrapClient, nil)
	netflow.WrapConnHandler(netflow.DropHandler(), wraps.wrap).ServeFlow(context.Background(), dropped)
	if !dropped.Dropped() {
		t.Error("the Drop of the wrapping flow did not drop the flow it wraps")
	}
}

func TestTheWrappedTCPConnHalfClosesAndResetsTheConnItWraps(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	inner := &halfClosingConn{Conn: a}
	f := flowtest.NewFlow("tcp", wrapTarget, wrapClient, inner)
	wraps := &wrapRecorder{}
	netflow.WrapConnHandler(netflow.HandlerFunc(func(_ context.Context, f netflow.Flow) {
		tf, _ := netflow.AsTCP(f)
		c, err := tf.AcceptTCP()
		if err != nil {
			t.Fatal(err)
		}
		if err := c.CloseWrite(); err != nil {
			t.Errorf("CloseWrite: %v", err)
		}
		c.Reset()
	}), wraps.wrap).ServeFlow(context.Background(), f)
	inner.mu.Lock()
	defer inner.mu.Unlock()
	if !inner.closedWrite || !inner.reset {
		t.Errorf("the conn wrapped was half-closed: %v, reset: %v; want both", inner.closedWrite, inner.reset)
	}
	if _, closes := wraps.all()[0].counts(); closes != 1 {
		t.Errorf("the wrapper was closed %d times by Reset, want once", closes)
	}
}

func TestTheWrappedUDPConnSendsItsDatagramsThroughAWrapperThatIsAPacketConnElsePastIt(t *testing.T) {
	for _, packet := range []bool{true, false} {
		session := flowtest.NewSession(wrapClient, wrapTarget)
		f := flowtest.NewFlow("udp", wrapTarget, wrapClient, session)
		wraps := &wrapRecorder{packet: packet}
		e := netflow.Unreachable(netflow.PortUnreachable)
		netflow.WrapConnHandler(netflow.HandlerFunc(func(_ context.Context, f netflow.Flow) {
			uf, _ := netflow.AsUDP(f)
			c, err := uf.AcceptUDP()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := c.WriteTo([]byte("reply"), net.UDPAddrFromAddrPort(wrapTarget)); err != nil {
				t.Errorf("WriteTo: %v", err)
			}
			if err := c.WriteICMPTo(e, wrapTarget); err != nil {
				t.Errorf("WriteICMPTo: %v", err)
			}
		}), wraps.wrap).ServeFlow(context.Background(), f)
		if reply, _, ok := session.NextReply(time.Second); !ok || string(reply) != "reply" {
			t.Errorf("wrapper a PacketConn %v: the client got %q (%v), want the reply", packet, reply, ok)
		}
		if writes, _ := wraps.all()[0].counts(); writes != map[bool]int{true: 1, false: 0}[packet] {
			t.Errorf("wrapper a PacketConn %v: %d datagrams went through it", packet, writes)
		}
		if sent := session.ICMPErrors(); len(sent) != 1 || sent[0].Err != e {
			t.Errorf("wrapper a PacketConn %v: the session sent the ICMP errors %v, want %v", packet, sent, e)
		}
	}
}

// copyingConn is a wrapper of a TCP flow's conn that counts the copies passed through its ReadFrom and WriteTo.
type copyingConn struct {
	net.Conn

	mu                  sync.Mutex
	readFroms, writeTos int
}

func (c *copyingConn) ReadFrom(r io.Reader) (int64, error) {
	c.mu.Lock()
	c.readFroms++
	c.mu.Unlock()
	return io.Copy(c.Conn, r)
}

func (c *copyingConn) WriteTo(w io.Writer) (int64, error) {
	c.mu.Lock()
	c.writeTos++
	c.mu.Unlock()
	return io.Copy(w, c.Conn)
}

// A copy to or from the conn of a TCP flow goes through the ReadFrom and WriteTo of its wrapper, which RelayConn tells, as one of the conn itself would: a relay keeps copying inside the kernel through a wrapper that does.
func TestTheWrappedTCPConnCopiesThroughTheWrapper(t *testing.T) {
	a, b := tcpPair(t)
	go func() {
		b.Write([]byte("hello"))
		b.CloseWrite()
		io.Copy(io.Discard, b)
	}()
	var wrapper *copyingConn
	wrap := func(_ netflow.Flow, c net.Conn) net.Conn {
		wrapper = &copyingConn{Conn: c}
		return wrapper
	}
	f := flowtest.NewFlow("tcp", wrapTarget, wrapClient, a)
	netflow.WrapConnHandler(netflow.HandlerFunc(func(_ context.Context, f netflow.Flow) {
		tf, _ := netflow.AsTCP(f)
		c, err := tf.AcceptTCP()
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if relayed, ok := c.(interface{ RelayConn() net.Conn }); !ok || relayed.RelayConn() != wrapper {
			t.Errorf("%T tells no RelayConn of the wrapper", c)
		}
		var got bytes.Buffer
		if n, err := io.Copy(&got, c); n != 5 || err != nil || got.String() != "hello" {
			t.Errorf("copied %d bytes %q from the client, %v; want hello", n, got.String(), err)
		}
		if _, err := io.Copy(c, struct{ io.Reader }{strings.NewReader("reply")}); err != nil {
			t.Errorf("copy to the client: %v", err)
		}
	}), wrap).ServeFlow(context.Background(), f)
	wrapper.mu.Lock()
	defer wrapper.mu.Unlock()
	if wrapper.writeTos != 1 || wrapper.readFroms != 1 {
		t.Errorf("copies through the WriteTo of the wrapper %d, its ReadFrom %d; want one each", wrapper.writeTos, wrapper.readFroms)
	}
}

// The conn of a UDP session reads and writes a datagram with its address as an AddrPort, through the wrapper that is a PacketConn.
func TestTheWrappedUDPConnReadsAndWritesAddrPorts(t *testing.T) {
	session := flowtest.NewSession(wrapClient, wrapTarget)
	session.Send([]byte("query"), wrapTarget)
	f := flowtest.NewFlow("udp", wrapTarget, wrapClient, session)
	wraps := &wrapRecorder{packet: true}
	netflow.WrapConnHandler(netflow.HandlerFunc(func(_ context.Context, f netflow.Flow) {
		uf, _ := netflow.AsUDP(f)
		c, err := uf.AcceptUDP()
		if err != nil {
			t.Fatal(err)
		}
		pc, ok := c.(interface {
			ReadFromAddrPort([]byte) (int, netip.AddrPort, error)
			WriteToAddrPort([]byte, netip.AddrPort) (int, error)
		})
		if !ok {
			t.Fatalf("%T reads and writes no AddrPort", c)
		}
		buf := make([]byte, 16)
		if n, from, err := pc.ReadFromAddrPort(buf); err != nil || string(buf[:n]) != "query" || from != wrapTarget {
			t.Errorf("ReadFromAddrPort = %q from %v, %v; want query to %v", buf[:n], from, err, wrapTarget)
		}
		if _, err := pc.WriteToAddrPort([]byte("reply"), wrapTarget); err != nil {
			t.Errorf("WriteToAddrPort: %v", err)
		}
	}), wraps.wrap).ServeFlow(context.Background(), f)
	if reply, from, ok := session.NextReply(time.Second); !ok || string(reply) != "reply" || from != wrapTarget {
		t.Errorf("the client got %q from %v (%v), want the reply from %v", reply, from, ok, wrapTarget)
	}
	if writes, _ := wraps.all()[0].counts(); writes != 1 {
		t.Errorf("%d datagrams went through the wrapper, want the reply", writes)
	}
}

// tcpPair returns both ends of a loopback TCP connection, closed when the test ends.
func tcpPair(t *testing.T) (*net.TCPConn, *net.TCPConn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	p, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		c.Close()
		p.Close()
	})
	return c.(*net.TCPConn), p.(*net.TCPConn)
}

// waitingConn is a wrapper that is a net.PacketConn and tells when it has a datagram.
type waitingConn struct {
	recordingPacketConn
	waits int
}

func (c *waitingConn) WaitRead() error {
	c.waits++
	return nil
}

func TestTheWrappedUDPConnWaitsForADatagramWhereItReadsThem(t *testing.T) {
	serve := func(wrap func(netflow.Flow, net.Conn) net.Conn) func() error {
		var wait func() error
		session := flowtest.NewSession(wrapClient, wrapTarget)
		netflow.WrapConnHandler(netflow.HandlerFunc(func(_ context.Context, f netflow.Flow) {
			uf, _ := netflow.AsUDP(f)
			c, err := uf.AcceptUDP()
			if err != nil {
				t.Fatal(err)
			}
			wait = datagram.Waiter(c)
		}), wrap).ServeFlow(context.Background(), flowtest.NewFlow("udp", wrapTarget, wrapClient, session))
		return wait
	}
	waiting := &waitingConn{}
	wait := serve(func(_ netflow.Flow, c net.Conn) net.Conn {
		waiting.recordingPacketConn = recordingPacketConn{recordingConn: &recordingConn{Conn: c}, pc: c.(net.PacketConn)}
		return waiting
	})
	if wait == nil || wait() != nil || waiting.waits != 1 {
		t.Errorf("the wrapper was waited for %d times, want once", waiting.waits)
	}
	// A wrapper that reads datagrams, and does not tell when it has one, is not waited for past it.
	if serve((&wrapRecorder{packet: true}).wrap) != nil {
		t.Error("the conn past a wrapper that reads the datagrams is waited for")
	}
}
