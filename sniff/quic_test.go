package sniff

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http/httptest"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/wzshiming/sni/quicsni/quicid"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/flowtest"
	quichandler "github.com/wzshiming/netflow/handler/quic"
)

var testQUICTarget = netip.MustParseAddrPort("93.184.216.34:443")

// clientSocket is the socket of the client of a session, for its QUIC endpoint: what it writes the session sends, and it reads what the handler replies.
type clientSocket struct {
	mu      sync.Mutex
	session *flowtest.Session
	// local is the address of the socket; the zero one is testClient.
	local netip.AddrPort
	// serverIDs holds the IDs the server chose in the long headers of the datagrams read, and lastSent the last datagram sent with a short header.
	serverIDs map[string]bool
	lastSent  []byte
	closed    chan struct{}
	closeOnce sync.Once
}

// current returns the session the socket sends through.
func (c *clientSocket) current() *flowtest.Session {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.session
}

// rebind has the socket send through session from now on, as a client whose NAT bound it anew.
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
			if id, ok := quicid.ServerID(reply); ok {
				c.mu.Lock()
				if c.serverIDs == nil {
					c.serverIDs = map[string]bool{}
				}
				c.serverIDs[string(id)] = true
				c.mu.Unlock()
			}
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
	if len(b) > 0 && b[0]&0xc0 == 0x40 {
		c.mu.Lock()
		c.lastSent = append(c.lastSent[:0], b...)
		c.mu.Unlock()
	}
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

// TestHandlerFindsTheQUICServerName has a QUIC handler, served the session a Handler sniffed, complete the handshake of the datagrams replayed.
func TestHandlerFindsTheQUICServerName(t *testing.T) {
	ts := httptest.NewUnstartedServer(nil)
	ts.StartTLS()
	defer ts.Close()
	roots := x509.NewCertPool()
	roots.AddCert(ts.Certificate())

	session := flowtest.NewSession(testClient, testQUICTarget)
	socket := &clientSocket{session: session, closed: make(chan struct{})}
	transport := &quic.Transport{Conn: socket}

	domains := make(chan string, 1)
	served := make(chan struct{})
	server := &quichandler.Handler{
		TLSConfig: &tls.Config{Certificates: ts.TLS.Certificates, NextProtos: []string{"echo"}},
		ServeConn: func(ctx context.Context, conn *quic.Conn) {
			close(served)
			<-ctx.Done()
		},
	}
	h := &Handler{Timeout: testWait, Handler: netflow.HandlerFunc(func(ctx context.Context, f netflow.Flow) {
		if p := ProtocolOf(ctx); p != QUIC {
			t.Errorf("protocol %q, want %q", p, QUIC)
		}
		domains <- netflow.Domain(ctx)
		server.ServeFlow(ctx, f)
	})}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.ServeFlow(ctx, flowtest.NewFlow("udp", testQUICTarget, testClient, session))
	}()
	defer func() {
		cancel()
		<-done
		// Closing the socket ends the reads of the transport, which its Close waits for.
		socket.Close()
		transport.Close()
	}()

	dialCtx, dialCancel := context.WithTimeout(t.Context(), testWait)
	defer dialCancel()
	config := &tls.Config{RootCAs: roots, ServerName: "example.com", NextProtos: []string{"echo"}}
	go transport.Dial(dialCtx, net.UDPAddrFromAddrPort(testQUICTarget), config, nil)

	select {
	case domain := <-domains:
		if domain != "example.com" {
			t.Errorf("domain %q, want example.com", domain)
		}
	case <-time.After(testWait):
		t.Fatal("the inner handler was not served")
	}
	select {
	case <-served:
	case <-time.After(testWait):
		t.Fatal("the handshake of the datagrams replayed did not complete")
	}
}

func TestHandlerServesOtherUDPAtOnce(t *testing.T) {
	session := flowtest.NewSession(testClient, testQUICTarget)
	other := netip.MustParseAddrPort("8.8.8.8:53")
	session.Send([]byte("dns query"), testQUICTarget)
	session.Send([]byte("to another"), other)
	got := make(chan []string, 1)
	h := &Handler{Timeout: testWait, Handler: netflow.HandlerFunc(func(ctx context.Context, f netflow.Flow) {
		conn, err := netflow.Accept(f)
		if err != nil {
			t.Error(err)
			return
		}
		pc := conn.(net.PacketConn)
		var read []string
		for range 2 {
			b := make([]byte, 100)
			n, addr, err := pc.ReadFrom(b)
			if err != nil {
				t.Error(err)
				break
			}
			read = append(read, string(b[:n])+" "+addr.String())
		}
		if netflow.Domain(ctx) != "" || ProtocolOf(ctx) != Unknown {
			t.Errorf("domain %q, protocol %q; want none, %q", netflow.Domain(ctx), ProtocolOf(ctx), Unknown)
		}
		got <- read
	})}
	start := time.Now()
	h.ServeFlow(t.Context(), flowtest.NewFlow("udp", testQUICTarget, testClient, session))
	if elapsed := time.Since(start); elapsed > testWait/2 {
		t.Errorf("served after %v, want at once", elapsed)
	}
	read := <-got
	want := []string{"dns query " + testQUICTarget.String(), "to another " + other.String()}
	if len(read) != 2 || read[0] != want[0] || read[1] != want[1] {
		t.Errorf("read %q, want %q", read, want)
	}
}

// echoStreams serves conn until ctx ends or conn fails, echoing each stream.
func echoStreams(ctx context.Context, conn *quic.Conn) {
	for {
		stream, err := conn.AcceptStream(ctx)
		if err != nil {
			return
		}
		go func() {
			defer stream.Close()
			io.Copy(stream, stream)
		}()
	}
}

// usesALearnedID reports whether the client of socket sends its datagrams with an ID that ids keeps for target and that the server did not choose in the handshake: quic-go moves on to such an ID, which the server gave it encrypted, as soon as the handshake is done, and only that once.
func (c *clientSocket) usesALearnedID(ids *quicid.Table, target netip.AddrPort) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	id := ids.ClientID(target, c.lastSent)
	return id != nil && !c.serverIDs[string(id)] && ids.Lookup(target, c.lastSent) != ""
}

// echo opens a stream of conn and returns what the server echoes of line.
func echo(t *testing.T, conn *quic.Conn, line string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), testWait)
	defer cancel()
	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatalf("open a stream: %v", err)
	}
	stream.SetDeadline(time.Now().Add(testWait))
	io.WriteString(stream, line)
	stream.Close()
	b, err := io.ReadAll(stream)
	if err != nil {
		t.Fatalf("read the echo of %q: %v", line, err)
	}
	return string(b)
}

// A client whose NAT binds it anew carries its connection on in another session, which begins with a short header: the session goes by the domain of the connection, to the handler that serves it.
func TestHandlerFollowsAQUICClientToAnotherSession(t *testing.T) {
	ts := httptest.NewUnstartedServer(nil)
	ts.StartTLS()
	defer ts.Close()
	roots := x509.NewCertPool()
	roots.AddCert(ts.Certificate())

	server := &quichandler.Handler{
		TLSConfig: &tls.Config{Certificates: ts.TLS.Certificates, NextProtos: []string{"echo"}},
		ServeConn: echoStreams,
	}
	sessions := make(chan string, 4)
	domains := netflow.NewDomainMux()
	domains.HandleFunc("example.com", func(ctx context.Context, f netflow.Flow) {
		sessions <- f.Client().String() + " " + netflow.Domain(ctx)
		server.ServeFlow(ctx, f)
	})
	domains.HandleFunc("", func(ctx context.Context, f netflow.Flow) {
		sessions <- f.Client().String() + " without a domain"
		f.Reject()
	})
	h := &Handler{Timeout: testWait, Handler: domains}

	serve := func(client netip.AddrPort) (*flowtest.Session, context.CancelFunc) {
		session := flowtest.NewSession(client, testQUICTarget)
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() {
			defer close(done)
			h.ServeFlow(ctx, flowtest.NewFlow("udp", testQUICTarget, client, session))
		}()
		return session, func() {
			cancel()
			<-done
		}
	}
	first, endFirst := serve(testClient)
	socket := &clientSocket{session: first, closed: make(chan struct{})}
	transport := &quic.Transport{Conn: socket}
	defer func() {
		socket.Close()
		transport.Close()
	}()
	defer endFirst()

	ctx, cancel := context.WithTimeout(t.Context(), testWait)
	defer cancel()
	conn, err := transport.Dial(ctx, net.UDPAddrFromAddrPort(testQUICTarget), &tls.Config{RootCAs: roots, ServerName: "example.com", NextProtos: []string{"echo"}}, nil)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	if got := echo(t, conn, "hello"); got != "hello" {
		t.Fatalf("echo %q, want hello", got)
	}
	if got, want := <-sessions, testClient.String()+" example.com"; got != want {
		t.Fatalf("first session served as %q, want %q", got, want)
	}

	// The client goes on with the ID it moves on to after the handshake, which the Handler learns only from a datagram of the first session: it moves once the Handler learned it, as a client whose NAT binds it anew some time after it began, not while its datagrams with that ID are still to be sent.
	for deadline := time.Now().Add(testWait); !socket.usesALearnedID(h.quicIDs(), testQUICTarget); {
		if time.Now().After(deadline) {
			t.Fatal("the client did not move on to an ID the Handler learned")
		}
		if got := echo(t, conn, "settle"); got != "settle" {
			t.Fatalf("echo %q, want settle", got)
		}
	}

	moved := netip.MustParseAddrPort("10.0.0.3:50000")
	second, endSecond := serve(moved)
	defer endSecond()
	socket.rebind(second)
	if got := echo(t, conn, "moved"); got != "moved" {
		t.Fatalf("echo after the client moved %q, want moved", got)
	}
	if got, want := <-sessions, moved.String()+" example.com"; got != want {
		t.Fatalf("session of the moved client served as %q, want %q", got, want)
	}
	endFirst()
	if got := echo(t, conn, "again"); got != "again" {
		t.Fatalf("echo once the first session ended %q, want again", got)
	}
}

// A client that moves on purpose probes a path from its new address with a connection ID it never used before, which the server gave it encrypted: with the IDs the server makes in the table the Handler looks them up in, the session goes by the domain of the connection.
func TestHandlerFollowsAQUICClientThatMovesOnPurpose(t *testing.T) {
	for _, shared := range []bool{true, false} {
		t.Run(fmt.Sprint("shared table ", shared), func(t *testing.T) {
			ts := httptest.NewUnstartedServer(nil)
			ts.StartTLS()
			defer ts.Close()
			roots := x509.NewCertPool()
			roots.AddCert(ts.Certificate())

			ids := new(quicid.Table)
			server := &quichandler.Handler{
				TLSConfig: &tls.Config{Certificates: ts.TLS.Certificates, NextProtos: []string{"echo"}},
				ServeConn: echoStreams,
				IDs:       ids,
			}
			sessions := make(chan string, 4)
			domains := netflow.NewDomainMux()
			domains.HandleFunc("example.com", func(ctx context.Context, f netflow.Flow) {
				sessions <- f.Client().String() + " " + netflow.Domain(ctx)
				server.ServeFlow(ctx, f)
			})
			domains.HandleFunc("", func(ctx context.Context, f netflow.Flow) {
				sessions <- f.Client().String() + " without a domain"
				f.Reject()
			})
			h := &Handler{Timeout: testWait, Handler: domains}
			if shared {
				h.QUICIDs = ids
			}

			// serve serves a session of client, which the transport returned sends through, until end is called; the transport is closed once the test ends, as quic-go closes the connections it dialled with it.
			serve := func(client netip.AddrPort) (transport *quic.Transport, end func()) {
				session := flowtest.NewSession(client, testQUICTarget)
				ctx, cancel := context.WithCancel(t.Context())
				done := make(chan struct{})
				go func() {
					defer close(done)
					h.ServeFlow(ctx, flowtest.NewFlow("udp", testQUICTarget, client, session))
				}()
				socket := &clientSocket{session: session, local: client, closed: make(chan struct{})}
				transport = &quic.Transport{Conn: socket}
				end = func() {
					cancel()
					<-done
				}
				t.Cleanup(func() {
					end()
					socket.Close()
					transport.Close()
				})
				return transport, end
			}
			first, endFirst := serve(testClient)
			ctx, cancel := context.WithTimeout(t.Context(), testWait)
			defer cancel()
			conn, err := first.Dial(ctx, net.UDPAddrFromAddrPort(testQUICTarget), &tls.Config{RootCAs: roots, ServerName: "example.com", NextProtos: []string{"echo"}}, nil)
			if err != nil {
				t.Fatalf("dial: %v", err)
			}
			if got := echo(t, conn, "hello"); got != "hello" {
				t.Fatalf("echo %q, want hello", got)
			}
			<-sessions

			moved := netip.MustParseAddrPort("10.0.0.3:50000")
			second, _ := serve(moved)
			path, err := conn.AddPath(second)
			if err != nil {
				t.Fatalf("AddPath: %v", err)
			}
			// Without the table the probe goes unanswered until it gives up.
			probeWait := 300 * time.Millisecond
			if shared {
				probeWait = testWait
			}
			probeCtx, probeCancel := context.WithTimeout(t.Context(), probeWait)
			defer probeCancel()
			probeErr := path.Probe(probeCtx)
			got := <-sessions
			if !shared {
				if want := moved.String() + " without a domain"; got != want {
					t.Errorf("session of the moved client served as %q, want %q", got, want)
				}
				if probeErr == nil {
					t.Error("the path was validated through a session without a domain")
				}
				return
			}
			if want := moved.String() + " example.com"; got != want {
				t.Fatalf("session of the moved client served as %q, want %q", got, want)
			}
			if probeErr != nil {
				t.Fatalf("Probe: %v", probeErr)
			}
			if err := path.Switch(); err != nil {
				t.Fatalf("Switch: %v", err)
			}
			if got := echo(t, conn, "moved"); got != "moved" {
				t.Fatalf("echo after the client moved %q, want moved", got)
			}
			endFirst()
			if got := echo(t, conn, "again"); got != "again" {
				t.Fatalf("echo once the first session ended %q, want again", got)
			}
		})
	}
}
