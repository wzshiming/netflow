package udp

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/wzshiming/netflow"
)

func TestProxiedDialsOnceForAFullConeElseOnceForEachDestination(t *testing.T) {
	plain := func(string) (net.Conn, error) { return proxiedNewPlainConn(nil), nil }
	for _, scenario := range []struct {
		name string
		opts ProxiedOptions
		dial func(address string) (net.Conn, error)
		once bool
	}{
		{name: "full cone", dial: func(string) (net.Conn, error) { return proxiedNewConeConn(), nil }, once: true},
		{name: "plain conns", dial: plain},
		{name: "connected UDP conns", dial: func(address string) (net.Conn, error) { return net.Dial("udp", address) }},
		{name: "conns of a remote address of no standard type", dial: func(string) (net.Conn, error) { return proxiedRemoteAddrConn{proxiedNewPlainConn(nil)}, nil }},
		{name: "symmetric though the conns can address any", opts: ProxiedOptions{Symmetric: true}, dial: func(string) (net.Conn, error) { return proxiedPacketPlainConn{proxiedNewPlainConn(nil)}, nil }},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			dialer := &proxiedDialer{dial: scenario.dial}
			conn := proxiedSession(t, dialer, scenario.opts)
			first, second := proxiedUDPEcho(t), proxiedUDPEcho(t)
			proxiedWrite(t, conn, "first", first)
			proxiedWrite(t, conn, "second", second)
			proxiedWrite(t, conn, "again", first)
			got := map[string][]string{}
			for range 3 {
				payload, source := proxiedRead(t, conn)
				if _, ok := source.(*net.UDPAddr); !ok {
					t.Fatalf("reply source %v is a %T, want a *net.UDPAddr", source, source)
				}
				got[source.String()] = append(got[source.String()], payload)
			}
			if want := map[string][]string{first.String(): {"first", "again"}, second.String(): {"second"}}; !reflect.DeepEqual(got, want) {
				t.Fatalf("replies by source %v, want %v", got, want)
			}
			want := proxiedDials(first, second)
			if scenario.once {
				want = proxiedDials(first)
			}
			if got := dialer.recorded(); !slices.Equal(got, want) {
				t.Fatalf("dials %+v, want %+v", got, want)
			}
		})
	}
}

// proxiedAddrPorts is what a session socket does beyond net.PacketConn, for a relay.
type proxiedAddrPorts interface {
	ReadFromAddrPort([]byte) (int, netip.AddrPort, error)
	WriteToAddrPort([]byte, netip.AddrPort) (int, error)
	WaitRead() error
}

// waitingConeConn is a proxiedConeConn that tells when it has a datagram.
type waitingConeConn struct{ *proxiedConeConn }

func (conn waitingConeConn) WaitRead() error {
	select {
	case datagram := <-conn.replies:
		conn.replies <- datagram
		return nil
	case <-conn.closed:
		return net.ErrClosed
	}
}

func TestProxiedRelaysAddrPortsAndWaitsForTheRepliesOfEverySession(t *testing.T) {
	for _, scenario := range []struct {
		name  string
		dial  func(address string) (net.Conn, error)
		dials int
		wait  error
	}{
		{name: "full cone", dial: func(string) (net.Conn, error) { return waitingConeConn{proxiedNewConeConn()}, nil }, dials: 1},
		{name: "full cone that cannot wait", dial: func(string) (net.Conn, error) { return proxiedNewConeConn(), nil }, dials: 1, wait: errors.ErrUnsupported},
		{name: "a conn per destination", dial: func(string) (net.Conn, error) { return proxiedNewPlainConn(nil), nil }, dials: 2},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			dialer := &proxiedDialer{dial: scenario.dial}
			session := proxiedSession(t, dialer, ProxiedOptions{})
			conn := session.(proxiedAddrPorts)
			waited := make(chan error, 1)
			wait := func() { waited <- conn.WaitRead() }
			go wait()
			select {
			case err := <-waited:
				t.Fatalf("a wait returned %v before the first write", err)
			case <-time.After(20 * time.Millisecond):
			}
			first, second := netip.MustParseAddrPort("192.0.2.1:53"), netip.MustParseAddrPort("192.0.2.2:53")
			buf := make([]byte, 64)
			for i, write := range []struct {
				to, from netip.AddrPort
			}{
				{first, first},
				{second, second},
				// An IPv4-mapped address is the same destination.
				{netip.AddrPortFrom(netip.AddrFrom16(first.Addr().As16()), 53), first},
			} {
				payload := strconv.Itoa(i)
				if n, err := conn.WriteToAddrPort([]byte(payload), write.to); n != len(payload) || err != nil {
					t.Fatalf("WriteToAddrPort(%v) = %d, %v", write.to, n, err)
				}
				if err := testReceive(t, waited, "the wait for the reply"); err != scenario.wait {
					t.Fatalf("WaitRead = %v, want %v", err, scenario.wait)
				}
				// A second wait finds the reply still unread.
				if err := conn.WaitRead(); err != scenario.wait {
					t.Fatalf("a second WaitRead = %v, want %v", err, scenario.wait)
				}
				n, from, err := conn.ReadFromAddrPort(buf)
				if err != nil || string(buf[:n]) != payload || from != write.from {
					t.Fatalf("read %q from %v, %v, want %q from %v", buf[:n], from, err, payload, write.from)
				}
				go wait()
			}
			if got := len(dialer.recorded()); got != scenario.dials {
				t.Fatalf("%d dials, want %d", got, scenario.dials)
			}
			session.Close()
			if err := testReceive(t, waited, "the wait to end with the session"); err != scenario.wait && !errors.Is(err, net.ErrClosed) {
				t.Fatalf("WaitRead of a closed session = %v", err)
			}
		})
	}
}

func TestProxiedReadsNoReplyFoundByAWaitOnceClosed(t *testing.T) {
	// Several times, as a read that chose at random would pass now and then.
	for range 20 {
		conn := proxiedSession(t, &proxiedDialer{dial: func(string) (net.Conn, error) { return proxiedNewPlainConn(nil), nil }}, ProxiedOptions{})
		proxiedWrite(t, conn, "x", proxiedAddrPort("192.0.2.1:53"))
		wait := conn.(proxiedAddrPorts).WaitRead
		if err := wait(); err != nil {
			t.Fatal(err)
		}
		conn.Close()
		if err := wait(); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("a wait after Close = %v, want net.ErrClosed", err)
		}
		if _, _, err := conn.ReadFrom(make([]byte, 8)); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("a read after Close = %v, want net.ErrClosed", err)
		}
	}
}

func TestProxiedReadWaitsForFirstWriteAndFailsWithTheFullConeConn(t *testing.T) {
	cone := proxiedNewConeConn()
	read := make(chan string, 1)
	conn := proxiedSession(t, &proxiedDialer{dial: func(string) (net.Conn, error) {
		if len(read) != 0 {
			t.Error("a read returned before the first write")
		}
		return cone, nil
	}}, ProxiedOptions{})
	go func() {
		buf := make([]byte, 8)
		n, _, err := conn.ReadFrom(buf)
		if err != nil {
			read <- err.Error()
			return
		}
		read <- string(buf[:n])
	}()
	proxiedWrite(t, conn, "first", proxiedAddrPort("192.0.2.1:53"))
	if got := testReceive(t, read, "the read of the reply to the first write"); got != "first" {
		t.Fatalf("read %q, want the reply first that only the write makes", got)
	}
	cone.Close()
	if _, _, err := conn.ReadFrom(make([]byte, 8)); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("read after the conn failed: %v, want its net.ErrClosed", err)
	}
}

func TestProxiedRedialsAfterReadFailure(t *testing.T) {
	failing := proxiedNewPlainConn(errors.New("tt conn gone"))
	dialer := &proxiedDialer{dial: func(string) (net.Conn, error) {
		select {
		case <-failing.closed:
			return proxiedNewPlainConn(nil), nil
		default:
			return failing, nil
		}
	}}
	conn := proxiedSession(t, dialer, ProxiedOptions{})
	destination := proxiedAddrPort("192.0.2.1:53")
	proxiedWrite(t, conn, "first", destination)
	proxiedClosed(t, failing)
	proxiedWrite(t, conn, "second", destination)
	if payload, source := proxiedRead(t, conn); payload != "second" || source.String() != destination.String() {
		t.Fatalf("read %q from %v, want second from %v", payload, source, destination)
	}
	if got := len(dialer.recorded()); got != 2 {
		t.Fatalf("%d dials, want a second dial after the read failed", got)
	}
}

func TestProxiedFailedFirstDialHoldsOffTheWholeSessionUntilItsRetry(t *testing.T) {
	refused := errors.New("tt refused")
	dialer := &proxiedDialer{dial: func(string) (net.Conn, error) { return nil, refused }}
	conn := proxiedSession(t, dialer, ProxiedOptions{FailTimeout: time.Hour})
	first, second := proxiedAddrPort("192.0.2.1:53"), proxiedAddrPort("192.0.2.2:53")
	for _, to := range []net.Addr{first, first, second} {
		if _, err := conn.WriteTo([]byte("x"), to); !errors.Is(err, refused) {
			t.Fatalf("write to %v: %v, want the remembered %v", to, err, refused)
		}
	}
	if want := proxiedDials(first); !slices.Equal(dialer.recorded(), want) {
		t.Fatalf("dials %+v, want only %+v within the retry delay", dialer.recorded(), want)
	}
	dialer.setDial(func(string) (net.Conn, error) { return proxiedNewConeConn(), nil })
	session := conn.(*proxiedConn)
	session.mu.Lock()
	session.failure.retry = time.Now()
	session.mu.Unlock()
	proxiedWrite(t, conn, "second", second)
	if payload, _ := proxiedRead(t, conn); payload != "second" {
		t.Fatalf("read %q, want second", payload)
	}
	if want := proxiedDials(first, second); !slices.Equal(dialer.recorded(), want) {
		t.Fatalf("dials %+v, want %+v: the first datagram past the retry dials again", dialer.recorded(), want)
	}
}

func TestProxiedFailedDialHoldsOffOnlyItsDestination(t *testing.T) {
	for _, scenario := range []struct {
		name      string
		opts      ProxiedOptions
		failFirst bool
	}{
		{name: "after a first conn tied to its destination"},
		{name: "symmetric, at its first dial", opts: ProxiedOptions{Symmetric: true}, failFirst: true},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			refused := errors.New("tt refused")
			first, failing, third := proxiedAddrPort("192.0.2.1:53"), proxiedAddrPort("192.0.2.2:53"), proxiedAddrPort("192.0.2.3:53")
			dialer := &proxiedDialer{dial: func(address string) (net.Conn, error) {
				if address == failing.String() {
					return nil, refused
				}
				return proxiedNewPlainConn(nil), nil
			}}
			opts := scenario.opts
			opts.FailTimeout = time.Hour
			conn := proxiedSession(t, dialer, opts)
			if !scenario.failFirst {
				proxiedWrite(t, conn, "first", first)
				proxiedRead(t, conn)
			}
			proxiedRefused(t, conn, failing, refused)
			if _, err := conn.WriteTo([]byte("x"), failing); !errors.Is(err, refused) {
				t.Fatalf("write to %v: %v, want the remembered %v", failing, err, refused)
			}
			for _, to := range []*net.UDPAddr{first, third} {
				proxiedWrite(t, conn, to.String(), to)
				if payload, source := proxiedRead(t, conn); payload != to.String() || source.String() != to.String() {
					t.Fatalf("read %q from %v, want the reply from %v", payload, source, to)
				}
			}
			if want := proxiedDials(first, failing, third); !slices.Equal(dialer.recorded(), want) {
				t.Fatalf("dials %+v, want %+v", dialer.recorded(), want)
			}
		})
	}
}

func TestProxiedForgetsDialFailuresPastTheirRetry(t *testing.T) {
	refused := errors.New("tt refused")
	reached := proxiedAddrPort("192.0.2.1:53")
	dialer := &proxiedDialer{dial: func(address string) (net.Conn, error) {
		if address == reached.String() {
			return proxiedNewPlainConn(nil), nil
		}
		return nil, refused
	}}
	conn := proxiedSession(t, dialer, ProxiedOptions{FailTimeout: time.Millisecond})
	proxiedWrite(t, conn, "first", reached)
	proxiedRead(t, conn)
	for _, failing := range []string{"192.0.2.2:53", "192.0.2.3:53"} {
		proxiedWrite(t, conn, "x", proxiedAddrPort(failing))
	}
	targets := conn.(*proxiedConn).targets
	remembered := func() int {
		targets.mu.Lock()
		defer targets.mu.Unlock()
		return len(targets.failures)
	}
	deadline := time.Now().Add(testWait)
	for remembered() != 2 {
		if time.Now().After(deadline) {
			t.Fatalf("%d dial failures remembered after %v, want both", remembered(), testWait)
		}
		time.Sleep(time.Millisecond)
	}
	for remembered() != 0 {
		proxiedWrite(t, conn, "again", reached)
		proxiedRead(t, conn)
		if time.Now().After(deadline) {
			t.Fatalf("%d dial failures still remembered %v past their retry", remembered(), testWait)
		}
	}
}

func TestProxiedIdleDestinationConnIsClosedAndRedialed(t *testing.T) {
	idle := 10 * time.Millisecond
	var mu sync.Mutex
	conns := map[string][]*proxiedPlainConn{}
	dialer := &proxiedDialer{dial: func(address string) (net.Conn, error) {
		mu.Lock()
		defer mu.Unlock()
		conns[address] = append(conns[address], proxiedNewPlainConn(nil))
		return conns[address][len(conns[address])-1], nil
	}}
	conn := proxiedSession(t, dialer, ProxiedOptions{IdleTimeout: idle})
	idled, other := proxiedAddrPort("192.0.2.1:53"), proxiedAddrPort("192.0.2.2:53")
	proxiedWrite(t, conn, "first", idled)
	proxiedRead(t, conn)
	mu.Lock()
	first := conns[idled.String()][0]
	mu.Unlock()
	deadline := time.After(testWait)
	for expired := false; !expired; {
		select {
		case <-first.closed:
			expired = true
		case <-time.After(idle):
			proxiedWrite(t, conn, "tick", other)
			proxiedRead(t, conn)
		case <-deadline:
			t.Fatal("idle destination conn not closed")
		}
	}
	proxiedWrite(t, conn, "again", idled)
	if payload, source := proxiedRead(t, conn); payload != "again" || source.String() != idled.String() {
		t.Fatalf("read %q from %v, want again from %v", payload, source, idled)
	}
	mu.Lock()
	defer mu.Unlock()
	if got := len(conns[idled.String()]); got != 2 {
		t.Fatalf("%d dials to %v, want a new dial after its conn idled", got, idled)
	}
}

func TestProxiedCloseClosesConnsAndEndsReadsAndWrites(t *testing.T) {
	for name, cone := range map[string]*bool{"before any write": nil, "full cone": new(true), "per destination": new(false)} {
		t.Run(name, func(t *testing.T) {
			var mu sync.Mutex
			var closers []proxiedCloser
			dialer := &proxiedDialer{dial: func(string) (net.Conn, error) {
				mu.Lock()
				defer mu.Unlock()
				if *cone {
					closers = append(closers, proxiedNewConeConn())
				} else {
					closers = append(closers, proxiedNewPlainConn(nil))
				}
				return closers[len(closers)-1].(net.Conn), nil
			}}
			conn := proxiedSession(t, dialer, ProxiedOptions{})
			if cone != nil {
				proxiedWrite(t, conn, "first", proxiedAddrPort("192.0.2.1:53"))
				proxiedWrite(t, conn, "second", proxiedAddrPort("192.0.2.2:53"))
				for range 2 {
					proxiedRead(t, conn)
				}
			}
			read := make(chan error, 1)
			go func() {
				_, _, err := conn.ReadFrom(make([]byte, 8))
				read <- err
			}()
			// Close ends the read once it waits, not only those that come after.
			time.Sleep(10 * time.Millisecond)
			conn.Close()
			if err := testReceive(t, read, "the end of the read on Close"); !errors.Is(err, net.ErrClosed) {
				t.Fatalf("read after Close: %v, want net.ErrClosed", err)
			}
			conn.Close()
			if _, err := conn.WriteTo([]byte("x"), proxiedAddrPort("192.0.2.1:53")); !errors.Is(err, net.ErrClosed) {
				t.Fatalf("write after Close: %v, want net.ErrClosed", err)
			}
			mu.Lock()
			defer mu.Unlock()
			for _, closer := range closers {
				proxiedClosed(t, closer)
			}
		})
	}
}

func TestProxiedCloseDuringDialEndsItAndClosesItsConn(t *testing.T) {
	for _, scenario := range []struct {
		name  string
		opts  ProxiedOptions
		first bool
		// fails is whether the dial fails with its ctx, as a real dialer does, rather than return a conn late.
		fails bool
	}{
		{name: "the first dial", first: true},
		{name: "the first dial failing with its ctx", first: true, fails: true},
		{name: "symmetric", opts: ProxiedOptions{Symmetric: true}},
		{name: "symmetric failing with its ctx", opts: ProxiedOptions{Symmetric: true}, fails: true},
		{name: "after a first conn tied to its destination"},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			first, slow := proxiedAddrPort("192.0.2.1:53"), proxiedAddrPort("192.0.2.2:53")
			dialing, closed := make(chan struct{}), make(chan struct{})
			late := proxiedNewPlainConn(nil)
			dialer := netflow.DialFunc(func(ctx context.Context, network, address string) (net.Conn, error) {
				if address != slow.String() {
					return proxiedNewPlainConn(nil), nil
				}
				close(dialing)
				// Close ends the dial's ctx; the dial returns once Close is done, or at once failing with the ctx.
				<-ctx.Done()
				if scenario.fails {
					late.Close()
					return nil, ctx.Err()
				}
				<-closed
				return late, nil
			})
			conn := proxiedSession(t, dialer, scenario.opts)
			if !scenario.first {
				proxiedWrite(t, conn, "first", first)
				proxiedRead(t, conn)
			}
			written := make(chan error, 1)
			go func() {
				_, err := conn.WriteTo([]byte("slow"), slow)
				written <- err
			}()
			testReceive(t, dialing, "the dial")
			conn.Close()
			close(closed)
			proxiedClosed(t, late)
			// The first write waits for its dial, which Close ends; the others are queued at once.
			if err := testReceive(t, written, "the write"); scenario.first != errors.Is(err, net.ErrClosed) || !scenario.first && err != nil {
				t.Fatalf("write during the dial: %v, want net.ErrClosed only for the first dial", err)
			}
			if _, err := conn.WriteTo([]byte("x"), slow); !errors.Is(err, net.ErrClosed) {
				t.Fatalf("write after Close: %v, want net.ErrClosed", err)
			}
		})
	}
}

func TestProxiedConcurrentWriteAndRead(t *testing.T) {
	for name, dial := range map[string]func(string) (net.Conn, error){
		"full cone":       func(string) (net.Conn, error) { return proxiedNewConeConn(), nil },
		"per destination": func(string) (net.Conn, error) { return proxiedNewPlainConn(nil), nil },
	} {
		t.Run(name, func(t *testing.T) {
			conn := proxiedSession(t, &proxiedDialer{dial: dial}, ProxiedOptions{})
			destinations := []net.Addr{proxiedAddrPort("192.0.2.1:53"), proxiedAddrPort("192.0.2.2:53")}
			const count = 64
			written := make(chan error, 1)
			go func() {
				for i := range count {
					if _, err := conn.WriteTo([]byte("x"), destinations[i%len(destinations)]); err != nil {
						written <- err
						return
					}
				}
				written <- nil
			}()
			for range count {
				proxiedRead(t, conn)
			}
			if err := <-written; err != nil {
				t.Fatalf("write: %v", err)
			}
		})
	}
}

// proxiedPerDestination are the sessions that dial each destination: by option, and by a first conn tied to its destination.
var proxiedPerDestination = map[string]ProxiedOptions{"symmetric": {Symmetric: true}, "first conn tied to its destination": {}}

func TestProxiedQueuesTheDatagramsOfADialInFlightInOrderWithoutDelayingOthers(t *testing.T) {
	for name, opts := range proxiedPerDestination {
		t.Run(name, func(t *testing.T) {
			first, slow, other := proxiedAddrPort("192.0.2.1:53"), proxiedAddrPort("192.0.2.2:53"), proxiedAddrPort("192.0.2.3:53")
			gate := make(chan struct{})
			release := sync.OnceFunc(func() { close(gate) })
			dialer := &proxiedDialer{dial: func(address string) (net.Conn, error) {
				if address == slow.String() {
					<-gate
				}
				return proxiedNewPlainConn(nil), nil
			}}
			conn := proxiedSession(t, dialer, opts)
			t.Cleanup(release)
			proxiedWrite(t, conn, "first", first)
			proxiedRead(t, conn)
			var want []string
			for i := range relayQueueLen + 6 {
				payload := strconv.Itoa(i)
				proxiedWriteWithin(t, conn, payload, slow)
				if i < relayQueueLen {
					want = append(want, payload)
				}
			}
			proxiedWriteWithin(t, conn, "other", other)
			if payload, source := proxiedRead(t, conn); payload != "other" || source.String() != other.String() {
				t.Fatalf("read %q from %v while %v dials, want other from %v", payload, source, slow, other)
			}
			release()
			var got []string
			for range want {
				payload, _ := proxiedRead(t, conn)
				got = append(got, payload)
			}
			if !slices.Equal(got, want) {
				t.Fatalf("read %v after the dial, want the first %d datagrams in order %v", got, relayQueueLen, want)
			}
			proxiedWrite(t, conn, "after", slow)
			if payload, _ := proxiedRead(t, conn); payload != "after" {
				t.Fatalf("read %q after the queued datagrams, want after: those past %d are dropped", payload, relayQueueLen)
			}
		})
	}
}

func TestProxiedFailedDialDropsTheDatagramsQueuedForIt(t *testing.T) {
	for name, opts := range proxiedPerDestination {
		t.Run(name, func(t *testing.T) {
			opts.FailTimeout = time.Hour
			first, slow := proxiedAddrPort("192.0.2.1:53"), proxiedAddrPort("192.0.2.2:53")
			refused := errors.New("tt refused")
			failing := make(chan struct{})
			var once sync.Once
			dialer := &proxiedDialer{dial: func(address string) (net.Conn, error) {
				failed := false
				if address == slow.String() {
					once.Do(func() {
						<-failing
						failed = true
					})
				}
				if failed {
					return nil, refused
				}
				return proxiedNewPlainConn(nil), nil
			}}
			conn := proxiedSession(t, dialer, opts)
			proxiedWrite(t, conn, "first", first)
			proxiedRead(t, conn)
			proxiedWriteWithin(t, conn, "dropped", slow)
			proxiedWriteWithin(t, conn, "dropped", slow)
			close(failing)
			proxiedRefused(t, conn, slow, refused)
			targets := conn.(*proxiedConn).targets
			targets.mu.Lock()
			failed := targets.failures[slow.String()]
			failed.retry = time.Now()
			targets.failures[slow.String()] = failed
			targets.mu.Unlock()
			proxiedWrite(t, conn, "after", slow)
			if payload, _ := proxiedRead(t, conn); payload != "after" {
				t.Fatalf("read %q first after the failed dial past its retry, want after: the datagrams queued for it are dropped", payload)
			}
		})
	}
}

// proxiedRefused writes to to until the write answers want, the error of its failed dial, failing after testWait.
func proxiedRefused(t *testing.T, conn net.PacketConn, to net.Addr, want error) {
	t.Helper()
	deadline := time.Now().Add(testWait)
	for {
		_, err := conn.WriteTo([]byte("x"), to)
		if errors.Is(err, want) {
			return
		}
		if err != nil || time.Now().After(deadline) {
			t.Fatalf("write to %v: %v, want %v once its dial failed", to, err, want)
		}
		time.Sleep(time.Millisecond)
	}
}

// proxiedWriteWithin writes payload to to, failing when the write does not return within testWait.
func proxiedWriteWithin(t *testing.T, conn net.PacketConn, payload string, to net.Addr) {
	t.Helper()
	written := make(chan error, 1)
	go func() {
		_, err := conn.WriteTo([]byte(payload), to)
		written <- err
	}()
	if err := testReceive(t, written, "the write to "+to.String()); err != nil {
		t.Fatalf("write to %v: %v", to, err)
	}
}

// proxiedSession is a session socket of Proxied over dialer with opts for testClient, closed when the test ends.
func proxiedSession(t *testing.T, dialer netflow.Dialer, opts ProxiedOptions) net.PacketConn {
	t.Helper()
	ctx := netflow.WithClientAddr(context.Background(), net.UDPAddrFromAddrPort(testClient))
	conn, err := Proxied(dialer, opts).ListenPacket(ctx, "udp4", ":0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

// proxiedPacketPlainConn is a proxiedPlainConn that is also a net.PacketConn, whose WriteTo and ReadFrom fail.
type proxiedPacketPlainConn struct{ *proxiedPlainConn }

func (conn proxiedPacketPlainConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	return 0, errors.New("tt: WriteTo on a conn of one destination")
}

func (conn proxiedPacketPlainConn) ReadFrom(p []byte) (int, net.Addr, error) {
	return 0, nil, errors.New("tt: ReadFrom on a conn of one destination")
}

func proxiedAddrPort(address string) *net.UDPAddr {
	return net.UDPAddrFromAddrPort(netip.MustParseAddrPort(address))
}

func proxiedWrite(t *testing.T, conn net.PacketConn, payload string, to net.Addr) {
	t.Helper()
	if _, err := conn.WriteTo([]byte(payload), to); err != nil {
		t.Fatalf("write to %v: %v", to, err)
	}
}

// proxiedRead reads one datagram from conn, failing after testWait by closing it.
func proxiedRead(t *testing.T, conn net.PacketConn) (string, net.Addr) {
	t.Helper()
	type reply struct {
		payload string
		source  net.Addr
		err     error
	}
	read := make(chan reply, 1)
	go func() {
		buf := make([]byte, 64)
		n, source, err := conn.ReadFrom(buf)
		read <- reply{payload: string(buf[:n]), source: source, err: err}
	}()
	select {
	case got := <-read:
		if got.err != nil {
			t.Fatalf("read: %v", got.err)
		}
		return got.payload, got.source
	case <-time.After(testWait):
		conn.Close()
		t.Fatal("no datagram to read")
		return "", nil
	}
}

// proxiedDialer dials each destination with its dial func and records the dials with the session's client.
type proxiedDialer struct {
	mu    sync.Mutex
	dials []proxiedDial
	dial  func(address string) (net.Conn, error)
}

func (dialer *proxiedDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	dialer.mu.Lock()
	dialer.dials = append(dialer.dials, proxiedDial{network: network, address: address, client: proxiedClient(ctx)})
	dial := dialer.dial
	dialer.mu.Unlock()
	return dial(address)
}

func (dialer *proxiedDialer) setDial(dial func(address string) (net.Conn, error)) {
	dialer.mu.Lock()
	defer dialer.mu.Unlock()
	dialer.dial = dial
}

// recorded are the dials so far, sorted by address.
func (dialer *proxiedDialer) recorded() []proxiedDial {
	dialer.mu.Lock()
	defer dialer.mu.Unlock()
	dials := slices.Clone(dialer.dials)
	slices.SortStableFunc(dials, func(a, b proxiedDial) int { return strings.Compare(a.address, b.address) })
	return dials
}

// proxiedDials are the UDP dials to addrs of a session of testClient, sorted as proxiedDialer.recorded sorts them.
func proxiedDials(addrs ...*net.UDPAddr) []proxiedDial {
	dials := make([]proxiedDial, len(addrs))
	for i, addr := range addrs {
		dials[i] = proxiedDial{network: "udp", address: addr.String(), client: testClient.String()}
	}
	slices.SortStableFunc(dials, func(a, b proxiedDial) int { return strings.Compare(a.address, b.address) })
	return dials
}

// proxiedCloser is a fake conn whose closed channel is closed by Close.
type proxiedCloser interface{ isClosed() <-chan struct{} }

// proxiedClosed waits for closer to be closed.
func proxiedClosed(t *testing.T, closer proxiedCloser) {
	t.Helper()
	testReceive(t, closer.isClosed(), "the close of the conn")
}

// proxiedAddr is an address of no standard type.
type proxiedAddr string

func (addr proxiedAddr) Network() string { return "tt" }
func (addr proxiedAddr) String() string  { return string(addr) }

// proxiedConeConn is a dialed conn that can address any destination, echoing each datagram from a proxiedAddr of it.
type proxiedConeConn struct {
	net.Conn
	replies chan proxiedDatagram
	closed  chan struct{}
	once    sync.Once
}

type proxiedDatagram struct {
	payload []byte
	source  net.Addr
}

func proxiedNewConeConn() *proxiedConeConn {
	return &proxiedConeConn{replies: make(chan proxiedDatagram, 8), closed: make(chan struct{})}
}

func (conn *proxiedConeConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	conn.replies <- proxiedDatagram{payload: slices.Clone(p), source: proxiedAddr(addr.String())}
	return len(p), nil
}

func (conn *proxiedConeConn) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case datagram := <-conn.replies:
		return copy(p, datagram.payload), datagram.source, nil
	case <-conn.closed:
		return 0, nil, net.ErrClosed
	}
}

func (conn *proxiedConeConn) Close() error {
	conn.once.Do(func() { close(conn.closed) })
	return nil
}

func (conn *proxiedConeConn) LocalAddr() net.Addr       { return &net.UDPAddr{} }
func (conn *proxiedConeConn) isClosed() <-chan struct{} { return conn.closed }

// proxiedPlainConn is a dialed conn echoing each write, or failing every read with readErr.
type proxiedPlainConn struct {
	net.Conn
	readErr error
	replies chan []byte
	closed  chan struct{}
	once    sync.Once
}

func proxiedNewPlainConn(readErr error) *proxiedPlainConn {
	return &proxiedPlainConn{readErr: readErr, replies: make(chan []byte, 8), closed: make(chan struct{})}
}

func (conn *proxiedPlainConn) Write(p []byte) (int, error) {
	conn.replies <- slices.Clone(p)
	return len(p), nil
}

func (conn *proxiedPlainConn) Read(p []byte) (int, error) {
	if conn.readErr != nil {
		return 0, conn.readErr
	}
	select {
	case payload := <-conn.replies:
		return copy(p, payload), nil
	case <-conn.closed:
		return 0, net.ErrClosed
	}
}

func (conn *proxiedPlainConn) Close() error {
	conn.once.Do(func() { close(conn.closed) })
	return nil
}

func (conn *proxiedPlainConn) isClosed() <-chan struct{} { return conn.closed }

// proxiedRemoteAddrConn is a proxiedPlainConn reporting a remote address of no standard type.
type proxiedRemoteAddrConn struct{ *proxiedPlainConn }

func (conn proxiedRemoteAddrConn) RemoteAddr() net.Addr { return proxiedAddr("tt-remote") }

// proxiedDial is a dial a proxiedDialer recorded, with the client its ctx carries.
type proxiedDial struct{ network, address, client string }

// proxiedClient is the client ctx carries, as netflow.ClientAddr returns it, or "".
func proxiedClient(ctx context.Context) string {
	if client := netflow.ClientAddr(ctx); client != nil {
		return client.String()
	}
	return ""
}

// proxiedUDPEcho serves a UDP echo on IPv4 loopback until the test ends and returns its address.
func proxiedUDPEcho(t *testing.T) *net.UDPAddr {
	return proxiedUDPServer(t, func(payload []byte, _ net.Addr) []byte { return payload })
}

// proxiedUDPServer answers each datagram sent to it on IPv4 loopback with answer until the test ends, and returns its address.
func proxiedUDPServer(t *testing.T, answer func(payload []byte, from net.Addr) []byte) *net.UDPAddr {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			n, source, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			conn.WriteTo(answer(buf[:n], source), source)
		}
	}()
	return conn.LocalAddr().(*net.UDPAddr)
}

func TestProxiedHoldsMaxTargetsDestinationsClosingAnIdlestForOneMore(t *testing.T) {
	var mu sync.Mutex
	conns := map[string]*proxiedPlainConn{}
	dialer := &proxiedDialer{dial: func(address string) (net.Conn, error) {
		mu.Lock()
		defer mu.Unlock()
		conns[address] = proxiedNewPlainConn(nil)
		return conns[address], nil
	}}
	conn := proxiedSession(t, dialer, ProxiedOptions{Symmetric: true, MaxTargets: 2})
	first, second, third := proxiedAddrPort("192.0.2.1:53"), proxiedAddrPort("192.0.2.2:53"), proxiedAddrPort("192.0.2.3:53")
	for _, to := range []*net.UDPAddr{first, second, first, third} {
		proxiedWrite(t, conn, to.String(), to)
		proxiedRead(t, conn)
	}
	mu.Lock()
	idlest, kept := conns[second.String()], conns[first.String()]
	mu.Unlock()
	proxiedClosed(t, idlest)
	select {
	case <-kept.closed:
		t.Fatalf("the conn of %v, sent to after %v, was closed in its place", first, second)
	default:
	}
	proxiedWrite(t, conn, "again", second)
	if payload, source := proxiedRead(t, conn); payload != "again" || source.String() != second.String() {
		t.Fatalf("read %q from %v, want again from %v, dialled anew", payload, source, second)
	}
	if want := proxiedDials(first, second, second, third); !slices.Equal(dialer.recorded(), want) {
		t.Fatalf("dials %+v, want %+v", dialer.recorded(), want)
	}
}
