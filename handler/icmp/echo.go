package icmp

import (
	"context"
	"time"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/internal/datagram"
	"github.com/wzshiming/netflow/internal/idle"
	"github.com/wzshiming/netflow/internal/positive"
)

var _ netflow.Handler = Echo{}

// Echo serves an ICMP echo session by answering each echo request itself, with
// the echo reply carrying its sequence number and payload, so that its target
// answers a ping without a socket or a network behind it. It rejects other
// flows.
//
// Register it on a [netflow.ServeMux] for the addresses that are to answer,
// such as the address of a TUN device:
//
//	mux.Handle("icmp", "198.18.0.1", icmp.Echo{})
type Echo struct {
	// IdleTimeout is how long a session may last without an echo request.
	// If zero or negative, it is 30 seconds.
	IdleTimeout time.Duration
}

// ServeFlow accepts the session f and answers its echo requests until it idles,
// its conn fails or ctx ends, and then closes it.
func (h Echo) ServeFlow(ctx context.Context, f netflow.Flow) {
	icmpFlow, ok := netflow.AsICMP(f)
	if !ok {
		f.Reject()
		return
	}
	conn, err := icmpFlow.AcceptICMP()
	if err != nil {
		return
	}
	defer conn.Close()
	touch, stop := idle.Bind(ctx, positive.Or(h.IdleTimeout, defaultIdle), func() { conn.Close() })
	defer stop()
	reply := replyType(f.Target().Addr())
	lender := datagram.LendFor(conn)
	defer lender.Close()
	for {
		// The message read last is answered: its buffer goes back before the wait for the next.
		lender.Done()
		message := lender.Get()
		n, err := conn.Read(message[:])
		if err != nil {
			return
		}
		touch()
		if n < headerSize {
			continue
		}
		message[0] = reply
		if _, err := conn.Write(message[:n]); err != nil {
			return
		}
	}
}
