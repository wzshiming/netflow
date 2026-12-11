package defaultroute

import (
	"context"
	"errors"
	"net"
	"slices"
	"sync"
	"testing"
	"time"
)

// ttChanges is a changeSource whose generation a test bumps by hand, as the hub does on each route event.
type ttEvents struct{ c chan error }

func (e *ttEvents) wait() error { return <-e.c }

func ttHub(t *testing.T) (*hub, *ttEvents) {
	t.Helper()
	ev := &ttEvents{c: make(chan error)}
	h := newHub(func() (routeEvents, error) { return ev, nil })
	if err := h.start(); err != nil {
		t.Fatalf("start error = %v", err)
	}
	return h, ev
}

func TestHubCountsEvents(t *testing.T) {
	h, ev := ttHub(t)
	if gen, watching := h.generation(); gen != 0 || !watching {
		t.Fatalf("generation before any event = (%d, %t), want (0, true)", gen, watching)
	}
	ev.c <- nil
	ev.c <- nil
	// The third send returns once the hub has handled the second event and waits again.
	ev.c <- nil
	if gen, _ := h.generation(); gen < 2 {
		t.Errorf("generation after three events = %d, want at least 2", gen)
	}
}

func TestHubStopsWatchingWhenEventsFail(t *testing.T) {
	h, ev := ttHub(t)
	ev.c <- errors.New("tt: socket closed")
	<-h.failed
	gen, watching := h.generation()
	if watching || gen == 0 {
		t.Errorf("generation after the events failed = (%d, %t), want a bumped generation and not watching", gen, watching)
	}
	if err := h.start(); err == nil {
		t.Error("start after the events failed returned nil, want the failure")
	}
}

func TestHubWithoutEventsNeverWatches(t *testing.T) {
	h := newHub(nil)
	if err := h.start(); !errors.Is(err, errors.ErrUnsupported) {
		t.Errorf("start error = %v, want errors.ErrUnsupported", err)
	}
	if _, watching := h.generation(); watching {
		t.Error("watching = true without an event source")
	}
	if _, err := watch(t.Context(), h, nil, 0); !errors.Is(err, errors.ErrUnsupported) {
		t.Errorf("watch error = %v, want errors.ErrUnsupported", err)
	}
}

func TestHubOpenFailure(t *testing.T) {
	errOpen := errors.New("tt: no route socket")
	h := newHub(func() (routeEvents, error) { return nil, errOpen })
	if err := h.start(); !errors.Is(err, errOpen) {
		t.Errorf("start error = %v, want %v", err, errOpen)
	}
}

// ttIfaces is a Interface stand-in a test switches between interfaces.
type ttIfaces struct {
	mu      sync.Mutex
	current [2]*net.Interface
}

func (f *ttIfaces) set(ipv6 bool, iface *net.Interface) {
	f.mu.Lock()
	defer f.mu.Unlock()
	i := 0
	if ipv6 {
		i = 1
	}
	f.current[i] = iface
}

func (f *ttIfaces) lookup(ipv6 bool) (*net.Interface, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	i := 0
	if ipv6 {
		i = 1
	}
	if f.current[i] == nil {
		return nil, ErrNoDefaultRoute
	}
	return f.current[i], nil
}

func ttReceive(t *testing.T, changes <-chan Change) Change {
	t.Helper()
	select {
	case c, ok := <-changes:
		if !ok {
			t.Fatal("changes closed, want a change")
		}
		return c
	case <-time.After(5 * time.Second):
		t.Fatal("no change within 5s")
	}
	return Change{}
}

func TestWatchReportsDefaultInterfaceChanges(t *testing.T) {
	h, ev := ttHub(t)
	eth0, wlan0 := &net.Interface{Index: 2, Name: "eth0"}, &net.Interface{Index: 3, Name: "wlan0"}
	ifaces := &ttIfaces{}
	ifaces.set(false, eth0)
	changes, err := watch(t.Context(), h, ifaces.lookup, time.Millisecond)
	if err != nil {
		t.Fatalf("watch error = %v", err)
	}

	ifaces.set(false, wlan0)
	ev.c <- nil
	if got, want := ttReceive(t, changes).String(), "IPv4 default interface eth0 -> wlan0"; got != want {
		t.Errorf("change = %q, want %q", got, want)
	}

	// An event that changes neither family's interface reports nothing; the IPv6 one that follows reports only itself.
	ev.c <- nil
	time.Sleep(20 * time.Millisecond)
	ifaces.set(true, eth0)
	ev.c <- nil
	if got, want := ttReceive(t, changes).String(), "IPv6 default interface none -> eth0"; got != want {
		t.Errorf("change = %q, want %q", got, want)
	}

	ifaces.set(false, nil)
	ev.c <- nil
	c := ttReceive(t, changes)
	if c.Network != "ip4" || c.Old != wlan0 || c.New != nil {
		t.Errorf("change = %+v, want IPv4 wlan0 -> nil", c)
	}
}

func TestWatchCoalescesBurst(t *testing.T) {
	h, ev := ttHub(t)
	ifaces := &ttIfaces{}
	ifaces.set(false, &net.Interface{Index: 2, Name: "eth0"})
	changes, err := watch(t.Context(), h, ifaces.lookup, 50*time.Millisecond)
	if err != nil {
		t.Fatalf("watch error = %v", err)
	}
	// The interface flaps within the burst and ends where it started: nothing to report.
	ifaces.set(false, &net.Interface{Index: 3, Name: "wlan0"})
	ev.c <- nil
	ifaces.set(false, &net.Interface{Index: 2, Name: "eth0"})
	ev.c <- nil
	ifaces.set(false, &net.Interface{Index: 4, Name: "usb0"})
	ev.c <- nil
	var got []string
	got = append(got, ttReceive(t, changes).String())
	select {
	case c := <-changes:
		got = append(got, c.String())
	case <-time.After(150 * time.Millisecond):
	}
	if want := []string{"IPv4 default interface eth0 -> usb0"}; !slices.Equal(got, want) {
		t.Errorf("changes = %q, want %q", got, want)
	}
}

func TestWatchClosesWhenContextEnds(t *testing.T) {
	h, _ := ttHub(t)
	ctx, cancel := context.WithCancel(t.Context())
	changes, err := watch(ctx, h, (&ttIfaces{}).lookup, time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case _, ok := <-changes:
		if ok {
			t.Error("received a change, want the channel closed")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("changes not closed within 5s of the context ending")
	}
	h.mu.Lock()
	n := len(h.subs)
	h.mu.Unlock()
	if n != 0 {
		t.Errorf("hub holds %d subscriptions after the Watch ended, want 0", n)
	}
}

func TestWatchClosesWhenEventsFail(t *testing.T) {
	h, ev := ttHub(t)
	changes, err := watch(t.Context(), h, (&ttIfaces{}).lookup, time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	ev.c <- errors.New("tt: socket closed")
	select {
	case _, ok := <-changes:
		if ok {
			t.Error("received a change, want the channel closed")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("changes not closed within 5s of the events failing")
	}
}
