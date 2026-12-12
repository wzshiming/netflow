// Package netem provides a [netflow.Handler] that emulates the link between
// the client of a flow and its target: it serves each flow with another
// handler, delaying, pacing and, for datagrams, losing, duplicating and
// reordering what passes between them, as the netem of Linux does with the
// packets of an interface.
//
// Wrap the handler that serves the flows, a relay or a service of its own, in
// a [Handler], or a [netflow.ServeMux] to emulate one link for every flow:
//
//	mux.Handle("tcp", "", &netem.Handler{
//		Next: &tcp.Handler{},
//		Up:   netem.Profile{Latency: 40 * time.Millisecond, Rate: 1 << 20},
//		Down: netem.Profile{Latency: 40 * time.Millisecond, Rate: 4 << 20},
//	})
//
// Each direction of a link, Up from the client to the target and Down back,
// has a [Profile], which the flows of a Handler each emulate on their own:
// two flows do not share the rate of a direction.
//
// # Streams and datagrams
//
// The bytes of a TCP flow reach the Handler in order and none lost, the
// capture having taken the connection from the client, so a Handler delays
// and paces them but loses none: a byte arrives Latency, give or take Jitter,
// after it left, never before one written before it, and leaves no faster
// than Rate. The handshake of the connection takes as long as the round trip,
// a delay of each direction: the flow is accepted that much later, which a
// capture that rejects a flow left unanswered too long may not wait for.
//
// The datagrams of a UDP session and the messages of an ICMP echo session go
// one by one, each delayed on its own, so that Jitter reorders them, and are
// lost, duplicated and reordered as their Profile tells. A direction holding
// Buffer bytes not yet delivered drops a datagram that would hold more, where
// a stream waits for room.
package netem

import (
	"context"
	"math/rand/v2"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/internal/positive"
)

var _ netflow.Handler = (*Handler)(nil)

// A Profile describes one direction of a link. Its zero value delivers at
// once, as fast as the flow goes, and loses nothing.
type Profile struct {
	// Latency is how long what is sent takes to arrive.
	Latency time.Duration

	// Jitter varies the Latency of each delivery evenly within Jitter
	// either way, a delay never below zero. The bytes of a stream still
	// arrive in order; datagrams may overtake each other.
	Jitter time.Duration

	// Rate is the most bytes a second the direction carries: what is sent
	// leaves once the bytes sent before it have, at that rate. If zero or
	// negative, there is no limit.
	Rate int64

	// Buffer is the most bytes the direction holds sent and not yet
	// delivered: a stream waits for room, a datagram that would not fit is
	// dropped. Like the window of TCP, it bounds a stream to Buffer bytes
	// each Latency, whatever its Rate. If zero or negative, it is 4 MiB.
	Buffer int

	// Loss is the probability, from 0 to 1, that a datagram is lost. A
	// stream loses nothing.
	Loss float64

	// Duplicate is the probability, from 0 to 1, that a datagram is
	// delivered twice. A stream duplicates nothing.
	Duplicate float64

	// Reorder is the probability, from 0 to 1, that a datagram is delivered
	// without its Latency and Jitter, overtaking those sent before it, as
	// the reorder of Linux netem does. A stream stays in order.
	Reorder float64
}

const defaultBuffer = 4 << 20

func (p Profile) buffer() int { return positive.Or(p.Buffer, defaultBuffer) }

// delay returns how long a delivery takes: Latency, varied within Jitter.
func (p Profile) delay(r *random) time.Duration {
	d := p.Latency
	if p.Jitter > 0 {
		d += time.Duration((2*r.float64() - 1) * float64(p.Jitter))
	}
	return max(d, 0)
}

// transmit returns how long n bytes take to leave at Rate.
func (p Profile) transmit(n int) time.Duration {
	if p.Rate <= 0 {
		return 0
	}
	return time.Duration(float64(n) / float64(p.Rate) * float64(time.Second))
}

// segment returns how many bytes of a stream leave as one: a hundredth of a
// second of Rate, at least a packet, so that a large write arrives in steps;
// with no Rate, a write leaves whole.
func (p Profile) segment() int {
	if p.Rate <= 0 {
		return 0
	}
	return int(max(1500, min(p.Rate/100, 1<<20)))
}

// A Handler serves each flow with Next as though it came across a link, Up
// the direction from the client to the target and Down back. It rejects every
// flow if Next is nil.
//
// A Handler must not be copied after first use, and its fields must not be
// changed once it serves a flow.
type Handler struct {
	// Next serves the flows, each through the link.
	Next netflow.Handler

	// Up is the direction from the client to the target, Down that from
	// the target to the client.
	Up, Down Profile

	// Source, if not nil, is where the Handler draws the jitter, losses,
	// duplicates and reorders of every flow from, for runs that can be
	// repeated. If nil, they are drawn at random.
	Source rand.Source

	once   sync.Once
	random random
}

// ServeFlow serves f with Next, the conn of f that Next accepts carrying what
// passes either way through the link. A tcp flow is accepted once the round
// trip of its handshake passed, unless ctx ends first, and then left
// unanswered.
//
// Once Next returns, what is still on the way to the client is delivered
// before ServeFlow returns, for at most 30 seconds or until ctx ends, as a
// socket closed delivers what was written to it.
func (h *Handler) ServeFlow(ctx context.Context, f netflow.Flow) {
	if h.Next == nil {
		f.Reject()
		return
	}
	h.once.Do(func() {
		if h.Source != nil {
			h.random.r = rand.New(h.Source)
		}
	})
	stream := f.Network() == "tcp"
	var accepted atomic.Pointer[conn]
	h.Next.ServeFlow(ctx, netflow.WrapFlow(f, func(f netflow.Flow) (net.Conn, error) {
		if stream {
			if err := sleep(ctx, h.Up.delay(&h.random)+h.Down.delay(&h.random)); err != nil {
				return nil, err
			}
		}
		under, err := f.Accept()
		if err != nil {
			return nil, err
		}
		c := newConn(under, stream, newLink(h.Up, stream, &h.random), newLink(h.Down, stream, &h.random))
		accepted.Store(c)
		return c.exposed(), nil
	}))
	if c := accepted.Load(); c != nil {
		c.finish(ctx)
	}
}

// sleep waits for d, and fails if ctx ends first.
func sleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// random draws from the Source of a Handler, or at random without one.
type random struct {
	mu sync.Mutex
	r  *rand.Rand
}

func (r *random) float64() float64 {
	if r.r == nil {
		return rand.Float64()
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.r.Float64()
}

// chance reports whether an event of probability p happens.
func (r *random) chance(p float64) bool {
	return p > 0 && r.float64() < p
}
