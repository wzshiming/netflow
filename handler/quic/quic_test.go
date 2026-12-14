package quic

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http/httptest"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/wzshiming/sni/quicsni/quicid"

	"github.com/wzshiming/netflow/flowtest"
)

// testWait bounds every wait.
const testWait = 10 * time.Second

var (
	testClient = netip.MustParseAddrPort("10.0.0.2:40000")
	testTarget = netip.MustParseAddrPort("93.184.216.34:853")
	testOther  = netip.MustParseAddrPort("[2001:db8::1]:8853")
)

// testConfigs returns the TLS config of a server and that of a client trusting its certificate, which names example.com.
func testConfigs(t *testing.T) (server, client *tls.Config) {
	t.Helper()
	// The test server only lends its certificate.
	ts := httptest.NewUnstartedServer(nil)
	ts.StartTLS()
	t.Cleanup(ts.Close)
	roots := x509.NewCertPool()
	roots.AddCert(ts.Certificate())
	server = &tls.Config{Certificates: ts.TLS.Certificates, NextProtos: []string{"echo"}}
	client = &tls.Config{RootCAs: roots, ServerName: "example.com", NextProtos: []string{"echo"}}
	return server, client
}

// clientSocket is the socket of the client of a session, as a [net.PacketConn] for its QUIC transport: what it writes the session sends, and it reads what the handler replies.
type clientSocket struct {
	mu      sync.Mutex
	session *flowtest.Session
	// local is the address of the socket; the zero one is testClient.
	local     netip.AddrPort
	closed    chan struct{}
	closeOnce sync.Once
}

// current returns the session the socket sends through.
func (c *clientSocket) current() *flowtest.Session {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.session
}

// rebind has the socket send through session from now on, as a client whose NAT bound it anew, or that changed networks.
func (c *clientSocket) rebind(session *flowtest.Session) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.session = session
}

func (c *clientSocket) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		select {
		case <-c.closed:
			return 0, nil, net.ErrClosed
		default:
		}
		if reply, from, ok := c.current().NextReply(20 * time.Millisecond); ok {
			return copy(b, reply), net.UDPAddrFromAddrPort(from), nil
		}
	}
}

func (c *clientSocket) WriteTo(b []byte, addr net.Addr) (int, error) {
	select {
	case <-c.closed:
		return 0, net.ErrClosed
	default:
	}
	to := addr.(*net.UDPAddr).AddrPort()
	c.current().Send(b, netip.AddrPortFrom(to.Addr().Unmap(), to.Port()))
	return len(b), nil
}

func (c *clientSocket) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return nil
}

func (c *clientSocket) LocalAddr() net.Addr {
	if c.local.IsValid() {
		return net.UDPAddrFromAddrPort(c.local)
	}
	return net.UDPAddrFromAddrPort(testClient)
}
func (c *clientSocket) SetReadBuffer(int) error          { return nil }
func (c *clientSocket) SetWriteBuffer(int) error         { return nil }
func (c *clientSocket) SetDeadline(time.Time) error      { return nil }
func (c *clientSocket) SetReadDeadline(time.Time) error  { return nil }
func (c *clientSocket) SetWriteDeadline(time.Time) error { return nil }

// testEnv is a Handler serving one session: transport is the QUIC transport of its client, on the one socket of the session.
type testEnv struct {
	flow      flowtest.Flow
	session   *flowtest.Session
	socket    *clientSocket
	transport *quic.Transport
	config    *tls.Config
	cancel    context.CancelFunc
	done      chan struct{}
}

// testServe serves h a flow of network from testClient to testTarget until the test ends; config is that of the client.
func testServe(t *testing.T, h *Handler, network string, config *tls.Config) *testEnv {
	t.Helper()
	session := flowtest.NewSession(testClient, testTarget)
	socket := &clientSocket{session: session, closed: make(chan struct{})}
	transport := &quic.Transport{Conn: socket}
	ctx, cancel := context.WithCancel(context.Background())
	env := &testEnv{flow: flowtest.NewFlow(network, testTarget, testClient, session), session: session, socket: socket, transport: transport, config: config, cancel: cancel, done: make(chan struct{})}
	go func() {
		defer close(env.done)
		h.ServeFlow(ctx, env.flow)
	}()
	t.Cleanup(func() {
		cancel()
		env.wait(t, "its ctx ending")
		// Closing the socket ends the reads of the transport, which its Close waits for.
		socket.Close()
		transport.Close()
	})
	return env
}

// wait fails t unless ServeFlow returns within testWait.
func (env *testEnv) wait(t *testing.T, why string) {
	t.Helper()
	select {
	case <-env.done:
	case <-time.After(testWait):
		t.Fatalf("ServeFlow did not return within %v of %s", testWait, why)
	}
}

// dial returns a connection of the client to target, its handshake complete.
func (env *testEnv) dial(t *testing.T, target netip.AddrPort) *quic.Conn {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), testWait)
	defer cancel()
	conn, err := env.transport.Dial(ctx, net.UDPAddrFromAddrPort(target), env.config, nil)
	if err != nil {
		t.Fatalf("dial of %v: %v", target, err)
	}
	return conn
}

// ask opens a stream of conn, writes line to it and returns the line the server answers with.
func ask(t *testing.T, conn *quic.Conn, line string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), testWait)
	defer cancel()
	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.CancelRead(0)
	stream.SetDeadline(time.Now().Add(testWait))
	if _, err := fmt.Fprintln(stream, line); err != nil {
		t.Fatal(err)
	}
	stream.Close()
	answer, err := bufio.NewReader(stream).ReadString('\n')
	if err != nil {
		t.Fatalf("answer to %q: %q, %v", line, answer, err)
	}
	return answer[:len(answer)-1]
}

// serveLines serves conn until ctx ends or conn fails: each stream is answered one line, what answer returns for the line the stream carries.
func serveLines(ctx context.Context, conn *quic.Conn, answer func(line string) string) {
	for {
		stream, err := conn.AcceptStream(ctx)
		if err != nil {
			return
		}
		go func() {
			defer stream.Close()
			line, err := bufio.NewReader(stream).ReadString('\n')
			if err != nil {
				return
			}
			fmt.Fprintln(stream, answer(line[:len(line)-1]))
		}()
	}
}

// echoAddrs is a ServeConn that answers each line with itself and the addresses of the connection.
func echoAddrs(ctx context.Context, conn *quic.Conn) {
	serveLines(ctx, conn, func(line string) string {
		return fmt.Sprintf("%s from %v to %v", line, conn.RemoteAddr(), conn.LocalAddr())
	})
}

// addrPort returns the address and port of the UDP address a.
func addrPort(a net.Addr) netip.AddrPort {
	ap := a.(*net.UDPAddr).AddrPort()
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
}

func TestServesTheConnsOfASessionWithServeConn(t *testing.T) {
	serverConfig, clientConfig := testConfigs(t)
	states := make(chan tls.ConnectionState, 1)
	h := &Handler{TLSConfig: serverConfig, ServeConn: func(ctx context.Context, conn *quic.Conn) {
		states <- conn.ConnectionState().TLS
		echoAddrs(ctx, conn)
	}}
	env := testServe(t, h, "udp", clientConfig)
	conn := env.dial(t, testTarget)
	for _, line := range []string{"hello", "again"} {
		want := fmt.Sprintf("%s from %v to %v", line, testClient, testTarget)
		if got := ask(t, conn, line); got != want {
			t.Fatalf("answer = %q, want %q", got, want)
		}
	}
	if state := <-states; !state.HandshakeComplete || state.ServerName != "example.com" || state.NegotiatedProtocol != "echo" {
		t.Errorf("conn served: handshake complete %v, server name %q, protocol %q; want one after its handshake, for example.com and echo", state.HandshakeComplete, state.ServerName, state.NegotiatedProtocol)
	}
	if got := addrPort(conn.RemoteAddr()); got != testTarget {
		t.Errorf("the server answered the client from %v, want from %v", got, testTarget)
	}
	if !env.flow.Accepted() || env.flow.Rejected() {
		t.Errorf("flow accepted %v and rejected %v, want accepted", env.flow.Accepted(), env.flow.Rejected())
	}
}

// A session carries the datagrams of its client to any target: each target is served as an endpoint of its own, whatever its address and port.
func TestServesEachTargetOfASession(t *testing.T) {
	serverConfig, clientConfig := testConfigs(t)
	env := testServe(t, &Handler{TLSConfig: serverConfig, ServeConn: echoAddrs}, "udp", clientConfig)
	first, second := env.dial(t, testTarget), env.dial(t, testOther)
	again := env.dial(t, testTarget)
	for _, tc := range []struct {
		conn   *quic.Conn
		target netip.AddrPort
	}{{second, testOther}, {first, testTarget}, {again, testTarget}, {second, testOther}} {
		want := fmt.Sprintf("hello from %v to %v", testClient, tc.target)
		if got := ask(t, tc.conn, "hello"); got != want {
			t.Errorf("answer on a conn to %v = %q, want %q", tc.target, got, want)
		}
		if got := addrPort(tc.conn.RemoteAddr()); got != tc.target {
			t.Errorf("the server answered a conn to %v from %v", tc.target, got)
		}
	}
}

// What is no QUIC is dropped, and the session goes on.
func TestDropsTheDatagramsThatAreNoQUIC(t *testing.T) {
	serverConfig, clientConfig := testConfigs(t)
	env := testServe(t, &Handler{TLSConfig: serverConfig, ServeConn: echoAddrs}, "udp", clientConfig)
	for _, size := range []int{0, 1, 100, 1200, packetSize, packetSize + 1, 65507} {
		env.session.Send(make([]byte, size), testTarget)
	}
	conn := env.dial(t, testTarget)
	if got, want := ask(t, conn, "hello"), fmt.Sprintf("hello from %v to %v", testClient, testTarget); got != want {
		t.Fatalf("answer = %q, want %q", got, want)
	}
}

func TestClosesAConnOnceServeConnReturns(t *testing.T) {
	serverConfig, clientConfig := testConfigs(t)
	env := testServe(t, &Handler{TLSConfig: serverConfig, ServeConn: func(context.Context, *quic.Conn) {}}, "udp", clientConfig)
	conn := env.dial(t, testTarget)
	if err := closedByServer(t, conn); err != nil {
		t.Fatal(err)
	}
	// The session outlives its conns: the next one is served on it.
	env.dial(t, testTarget)
	if env.session.Closed() {
		t.Fatal("session closed with its conn")
	}
}

func TestEndsASessionWithItsContext(t *testing.T) {
	serverConfig, clientConfig := testConfigs(t)
	served := make(chan context.Context, 1)
	env := testServe(t, &Handler{TLSConfig: serverConfig, ServeConn: func(ctx context.Context, conn *quic.Conn) {
		served <- ctx
		echoAddrs(ctx, conn)
	}}, "udp", clientConfig)
	conn := env.dial(t, testTarget)
	ask(t, conn, "hello")
	ctx := <-served
	if err := ctx.Err(); err != nil {
		t.Fatalf("ctx of ServeConn while its session is served: %v", err)
	}
	env.cancel()
	env.wait(t, "its ctx ending")
	if ctx.Err() == nil {
		t.Error("ctx of ServeConn lasts after its session ended")
	}
	if !env.session.Closed() {
		t.Error("session left open after its ctx ended")
	}
	// The conn was closed, not left to idle: the client is told so.
	if err := closedByServer(t, conn); err != nil {
		t.Error(err)
	}
}

// closedByServer waits for the client's conn to end, and tells why unless the server closed it.
func closedByServer(t *testing.T, conn *quic.Conn) error {
	t.Helper()
	select {
	case <-conn.Context().Done():
	case <-time.After(testWait):
		return fmt.Errorf("client's conn not closed within %v", testWait)
	}
	var appErr *quic.ApplicationError
	if err := context.Cause(conn.Context()); !errors.As(err, &appErr) || !appErr.Remote || appErr.ErrorCode != 0 {
		return fmt.Errorf("client's conn ended with %v, want the server to have closed it without an error", err)
	}
	return nil
}

// ServeFlow returns once the calls of ServeConn returned.
func TestWaitsForServeConnToReturn(t *testing.T) {
	serverConfig, clientConfig := testConfigs(t)
	called, returning := make(chan struct{}), make(chan struct{})
	env := testServe(t, &Handler{TLSConfig: serverConfig, ServeConn: func(ctx context.Context, _ *quic.Conn) {
		close(called)
		<-ctx.Done()
		<-returning
	}}, "udp", clientConfig)
	env.dial(t, testTarget)
	<-called
	env.cancel()
	select {
	case <-env.done:
		t.Fatal("ServeFlow returned before its call of ServeConn did")
	case <-time.After(50 * time.Millisecond):
	}
	close(returning)
	env.wait(t, "ServeConn returning")
}

func TestEndsASessionThatIdles(t *testing.T) {
	serverConfig, clientConfig := testConfigs(t)
	served := make(chan context.Context, 1)
	env := testServe(t, &Handler{TLSConfig: serverConfig, IdleTimeout: 500 * time.Millisecond, ServeConn: func(ctx context.Context, conn *quic.Conn) {
		served <- ctx
		echoAddrs(ctx, conn)
	}}, "udp", clientConfig)
	conn := env.dial(t, testTarget)
	ask(t, conn, "hello")
	// Neither side sends another datagram: no keep-alive is configured.
	env.wait(t, "IdleTimeout passing without a datagram")
	if !env.session.Closed() {
		t.Error("session left open after it idled")
	}
	if ctx := <-served; ctx.Err() == nil {
		t.Error("ctx of ServeConn lasts after its session idled")
	}
}

// A target of a session that idles is dropped alone, and served anew with its next datagram.
func TestDropsATargetThatIdlesAndServesItAnew(t *testing.T) {
	serverConfig, clientConfig := testConfigs(t)
	dropped := make(chan struct{})
	var once sync.Once
	env := testServe(t, &Handler{TLSConfig: serverConfig, IdleTimeout: 500 * time.Millisecond, ServeConn: func(ctx context.Context, conn *quic.Conn) {
		if addrPort(conn.LocalAddr()) == testOther {
			context.AfterFunc(ctx, func() { once.Do(func() { close(dropped) }) })
		}
		echoAddrs(ctx, conn)
	}}, "udp", clientConfig)
	busy, idle := env.dial(t, testTarget), env.dial(t, testOther)
	ask(t, idle, "hello")
	// The first target is kept busy until the other one, left idle, is dropped.
	deadline := time.After(testWait)
busy:
	for {
		ask(t, busy, "hello")
		select {
		case <-dropped:
			break busy
		case <-deadline:
			t.Fatalf("target left idle not dropped within %v", testWait)
		case <-time.After(20 * time.Millisecond):
		}
	}
	if env.session.Closed() {
		t.Fatal("session closed with one target of it busy")
	}
	want := fmt.Sprintf("hello from %v to %v", testClient, testOther)
	if got := ask(t, env.dial(t, testOther), "hello"); got != want {
		t.Fatalf("answer of a target served anew = %q, want %q", got, want)
	}
}

func TestDropsTheDatagramsToOneMoreTargetThanMaxTargets(t *testing.T) {
	serverConfig, clientConfig := testConfigs(t)
	env := testServe(t, &Handler{TLSConfig: serverConfig, MaxTargets: 1, ServeConn: echoAddrs}, "udp", clientConfig)
	conn := env.dial(t, testTarget)
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if _, err := env.transport.Dial(ctx, net.UDPAddrFromAddrPort(testOther), clientConfig, nil); err == nil {
		t.Fatal("dial of a second target succeeded with MaxTargets 1")
	}
	if got, want := ask(t, conn, "hello"), fmt.Sprintf("hello from %v to %v", testClient, testTarget); got != want {
		t.Fatalf("answer of the first target = %q, want %q", got, want)
	}
}

func TestRejectsOtherNetworks(t *testing.T) {
	serverConfig, clientConfig := testConfigs(t)
	h := &Handler{TLSConfig: serverConfig, ServeConn: echoAddrs}
	for _, network := range []string{"tcp", "icmp"} {
		env := testServe(t, h, network, clientConfig)
		env.wait(t, "serving a flow of another network")
		if !env.flow.Rejected() || env.flow.Accepted() {
			t.Errorf("%s flow rejected %v and accepted %v, want rejected and never accepted", network, env.flow.Rejected(), env.flow.Accepted())
		}
	}
}

func TestRejectsEveryFlowWithoutConfigOrServeConn(t *testing.T) {
	serverConfig, clientConfig := testConfigs(t)
	for name, h := range map[string]*Handler{
		"zero":         {},
		"no TLSConfig": {Config: &quic.Config{}, ServeConn: echoAddrs},
		"no ServeConn": {TLSConfig: serverConfig},
	} {
		env := testServe(t, h, "udp", clientConfig)
		env.wait(t, "serving a flow with a Handler that has "+name)
		if !env.flow.Rejected() || env.flow.Accepted() {
			t.Errorf("%s: flow rejected %v and accepted %v, want rejected and never accepted", name, env.flow.Rejected(), env.flow.Accepted())
		}
	}
}

// A client whose address changes, as a NAT binding it anew changes it, comes in another session: its connection goes on, through the new session, also once the old one ended.
func TestFollowsAClientToAnotherSession(t *testing.T) {
	serverConfig, clientConfig := testConfigs(t)
	h := &Handler{TLSConfig: serverConfig, ServeConn: echoAddrs}
	env := testServe(t, h, "udp", clientConfig)
	conn := env.dial(t, testTarget)
	if got, want := ask(t, conn, "hello"), fmt.Sprintf("hello from %v to %v", testClient, testTarget); got != want {
		t.Fatalf("answer = %q, want %q", got, want)
	}

	moved := netip.MustParseAddrPort("10.0.0.3:50000")
	session := flowtest.NewSession(moved, testTarget)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.ServeFlow(ctx, flowtest.NewFlow("udp", testTarget, moved, session))
	}()
	defer func() {
		cancel()
		<-done
	}()
	env.socket.rebind(session)

	// The client reads the replies of the new session alone. The server answers it at its new address once it validated it.
	askUntil(t, conn, "moved", fmt.Sprintf("moved from %v to %v", moved, testTarget))
	env.cancel()
	env.wait(t, "its ctx ending")
	if !env.session.Closed() {
		t.Fatal("the old session left open after its ctx ended")
	}
	if got, want := ask(t, conn, "again"), fmt.Sprintf("again from %v to %v", moved, testTarget); got != want {
		t.Fatalf("answer once the old session ended = %q, want %q", got, want)
	}
	if conn.Context().Err() != nil {
		t.Fatalf("the connection ended: %v", context.Cause(conn.Context()))
	}
}

// The connections of two clients of a target are served by one server, each answered through its own session.
func TestServesTheClientsOfATargetApart(t *testing.T) {
	serverConfig, clientConfig := testConfigs(t)
	h := &Handler{TLSConfig: serverConfig, ServeConn: echoAddrs}
	first := testServe(t, h, "udp", clientConfig)
	other := netip.MustParseAddrPort("10.0.0.4:40000")
	session := flowtest.NewSession(other, testTarget)
	socket := &clientSocket{session: session, closed: make(chan struct{})}
	transport := &quic.Transport{Conn: socket}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.ServeFlow(ctx, flowtest.NewFlow("udp", testTarget, other, session))
	}()
	defer func() {
		cancel()
		<-done
		socket.Close()
		transport.Close()
	}()
	second := &testEnv{transport: transport, config: clientConfig}
	a, b := first.dial(t, testTarget), second.dial(t, testTarget)
	for range 2 {
		if got, want := ask(t, a, "a"), fmt.Sprintf("a from %v to %v", testClient, testTarget); got != want {
			t.Errorf("answer to the first client = %q, want %q", got, want)
		}
		if got, want := ask(t, b, "b"), fmt.Sprintf("b from %v to %v", other, testTarget); got != want {
			t.Errorf("answer to the other client = %q, want %q", got, want)
		}
	}
	// The first session ending leaves the other's connection served.
	first.cancel()
	first.wait(t, "its ctx ending")
	if got, want := ask(t, b, "b"), fmt.Sprintf("b from %v to %v", other, testTarget); got != want {
		t.Errorf("answer to the other client once the first left = %q, want %q", got, want)
	}
}

// A client that moves on purpose probes a path from its new address, in another session, with a connection ID it never used before: the connection goes on there. Each ID the server makes is added to IDs with the server name of its connection.
func TestFollowsAClientThatMovesOnPurpose(t *testing.T) {
	serverConfig, clientConfig := testConfigs(t)
	ids := new(quicid.Table)
	h := &Handler{TLSConfig: serverConfig, ServeConn: echoAddrs, IDs: ids}
	env := testServe(t, h, "udp", clientConfig)
	conn := env.dial(t, testTarget)
	ask(t, conn, "hello")

	moved := netip.MustParseAddrPort("10.0.0.3:50000")
	session := flowtest.NewSession(moved, testTarget)
	socket := &clientSocket{session: session, local: moved, closed: make(chan struct{})}
	transport := &quic.Transport{Conn: socket}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.ServeFlow(ctx, flowtest.NewFlow("udp", testTarget, moved, session))
	}()
	defer func() {
		cancel()
		<-done
		socket.Close()
		transport.Close()
	}()
	path, err := conn.AddPath(transport)
	if err != nil {
		t.Fatalf("AddPath: %v", err)
	}
	probeCtx, probeCancel := context.WithTimeout(context.Background(), testWait)
	defer probeCancel()
	if err := path.Probe(probeCtx); err != nil {
		t.Fatalf("Probe: %v", err)
	}
	if err := path.Switch(); err != nil {
		t.Fatalf("Switch: %v", err)
	}
	askUntil(t, conn, "moved", fmt.Sprintf("moved from %v to %v", moved, testTarget))
	// The old session ends; the client's first transport stays, as quic-go closes the connections it dialled with it.
	env.cancel()
	select {
	case <-env.done:
	case <-time.After(testWait):
		t.Fatal("the old session did not end")
	}
	if got, want := ask(t, conn, "again"), fmt.Sprintf("again from %v to %v", moved, testTarget); got != want {
		t.Fatalf("answer once the old session ended = %q, want %q", got, want)
	}

	// The server added its IDs to the table: it reads the IDs of the target by their length.
	short := append([]byte{0x40}, make([]byte, 63)...)
	if id := ids.ClientID(testTarget, short); len(id) == 0 {
		t.Error("the length of the IDs of the target not known to IDs")
	}
}

// askUntil asks line on conn until the server answers want, which it does once it switched to the path the client moved to.
func askUntil(t *testing.T, conn *quic.Conn, line, want string) {
	t.Helper()
	for deadline := time.Now().Add(testWait); ; {
		got := ask(t, conn, line)
		if got == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("answer to %q = %q, want %q within %v", line, got, want, testWait)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestExitAtOnce has the two members of a server exit at once, many times: one of them must shut the server down, else it runs on with no member.
func TestExitAtOnce(t *testing.T) {
	h := &Handler{}
	other := netip.MustParseAddrPort("10.0.0.3:40000")
	for range 1000 {
		a := &member{s: &session{client: testClient}}
		b := &member{s: &session{client: other}}
		a.tg = h.enter(testTarget, a)
		b.tg = h.enter(testTarget, b)
		var wg sync.WaitGroup
		wg.Go(func() { h.exit(a) })
		wg.Go(func() { h.exit(b) })
		wg.Wait()
		h.mu.RLock()
		left := len(h.targets)
		h.mu.RUnlock()
		if left != 0 || a.tg.ctx.Err() == nil {
			t.Fatalf("after both members exited: %d targets left, server ctx error %v", left, a.tg.ctx.Err())
		}
	}
}
