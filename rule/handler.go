package rule

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/sniff"
)

// Handler serves each flow of a capture as the rules of its Matcher say: the flow of a capture rule is served by Capture with a ctx that carries the Name of the rule, see WithName,
// that of a reject rule is rejected, and that of a pass rule, or that no rule matches, is served by Pass, which relays it to its target off the capture, see Captured.
// A flow whose rule depends on its protocol or its domain, see Matcher.Find, is accepted and sniffed first, within SniffTimeout, by a sniff.Handler, and its ctx carries the domain found, see netflow.Domain.
//
// A capture whose backend cannot tell the target of a flow hands it with an unspecified address and the port it was sent to: such a flow is matched by its port, its source and what sniffing finds, see Matcher.OfPort,
// and served by Capture unless a reject rule takes it, since it cannot be relayed.
//
// The flows of a network of no rule, ICMP, are served by Capture as they are.
//
// tproxy and tun share it: tproxy for the traffic its backends capture by addresses and ports, which the rules then name, reject or let through by what sniffing finds, see Kernel; tun for all the traffic its routes take into the TUN.
// A Handler must not be copied after first use, and its fields not changed: it may serve many flows at once.
type Handler struct {
	// Matcher returns the rules each flow is matched by when it comes, so that they may change while the flows are served; nil, or a nil *Matcher, serves every flow by Capture.
	Matcher func() *Matcher
	// Capture serves the flows of the capture rules; nil rejects them.
	Capture netflow.Handler
	// Pass serves the flows the rules let through, relaying them to their target; nil rejects them.
	Pass netflow.Handler
	// SniffTimeout is how long a flow whose rule depends on its protocol or its domain waits for its client to send what tells them; 0 means 300ms.
	SniffTimeout time.Duration
	// Source returns the source of a flow, the address and port its client sends from, an invalid one when it is not known, which a rule of sources does not match; nil takes the Client of the flow.
	Source func(netflow.Flow) netip.AddrPort
	// Captured tells that the capture took only the traffic the rules of Kernel capture, matching it by addresses and ports alone, as the backends of tproxy do, which reject the traffic of the reject rules that sniff nothing themselves: the capture decided already that a flow is not let through,
	// unless sniffing finds a rule that lets it through. A flow no rule is found to capture or reject, as one whose source is not known, which no rule of sources matches, or one taken just before the rules changed, is then served by Capture;
	// only one that sniffing found the rules let through is served by Pass. Without it, as for the traffic of a TUN, which its routes take whatever the rules, every flow the rules let through or do not match is served by Pass.
	Captured bool
	// IsLocal reports whether an address is one of the machine, which a rule of @local matches; nil takes the addresses of the interfaces of the machine, listed at most once a second.
	IsLocal func(netip.Addr) bool

	sniffOnce sync.Once
	// sniffer sniffs the flows of every rule that needs it: one for all of them, so that it follows a QUIC connection from one session to another.
	sniffer *sniff.Handler
}

// ServeFlow serves f as the rules say, see Handler.
func (h *Handler) ServeFlow(ctx context.Context, f netflow.Flow) {
	var m *Matcher
	if h.Matcher != nil {
		m = h.Matcher()
	}
	network := Network(f.Network())
	if m == nil || network != TCP && network != UDP {
		serveBy(ctx, h.Capture, f)
		return
	}
	t, known := h.traffic(m, f)
	r, ok, sniffs := ruleOf(m, t, known)
	if sniffs {
		h.sniff().ServeFlow(context.WithValue(ctx, sniffingKey{}, sniffing{m, t, known}), f)
		return
	}
	h.serve(ctx, f, r, ok, known, false)
}

// RuleOf returns the rule that decides f by what is known of it before it is sniffed, a capture or a reject rule, and whether one does, unless f is to be sniffed first, which sniffs reports.
// A rule that lets f through is not returned: ok is false then, as for no rule.
func (h *Handler) RuleOf(f netflow.Flow) (r Rule, ok, sniffs bool) {
	if h.Matcher == nil {
		return Rule{}, false, false
	}
	m := h.Matcher()
	if m == nil {
		return Rule{}, false, false
	}
	t, known := h.traffic(m, f)
	return ruleOf(m, t, known)
}

// serve serves f by r, the rule that captured or rejected it when ok, see ruleOf; sniffed tells whether f was sniffed.
func (h *Handler) serve(ctx context.Context, f netflow.Flow, r Rule, ok, known, sniffed bool) {
	switch {
	case ok && r.Action == Reject:
		f.Reject()
	case ok:
		if r.Name != "" {
			ctx = WithName(ctx, r.Name)
		}
		serveBy(ctx, h.Capture, f)
	case known && (sniffed || !h.Captured):
		serveBy(ctx, h.Pass, f)
	default:
		// The flow of an unknown target has nowhere to be relayed to, and one the capture took without a rule found to take it is left to Capture, see Captured.
		serveBy(ctx, h.Capture, f)
	}
}

// serveBy serves f by handler, rejecting it when handler is nil.
func serveBy(ctx context.Context, handler netflow.Handler, f netflow.Flow) {
	if handler == nil {
		f.Reject()
		return
	}
	handler.ServeFlow(ctx, f)
}

// sniff returns the sniff.Handler of h, which serves each flow it sniffed by the rules it was to be sniffed for.
func (h *Handler) sniff() *sniff.Handler {
	h.sniffOnce.Do(func() {
		h.sniffer = &sniff.Handler{Timeout: h.SniffTimeout, Handler: netflow.HandlerFunc(func(ctx context.Context, f netflow.Flow) {
			s := ctx.Value(sniffingKey{}).(sniffing)
			s.t.Protocol, s.t.Domain = sniff.ProtocolOf(ctx), netflow.Domain(ctx)
			if s.t.Protocol == AnyProtocol {
				// A flow that could not be read tells nothing either.
				s.t.Protocol = Unknown
			}
			r, ok, _ := ruleOf(s.m, s.t, s.known)
			h.serve(ctx, f, r, ok, s.known, true)
		})}
	})
	return h.sniffer
}

// sniffingKey is the key of the sniffing of a flow in its ctx, which ServeFlow hands to the sniff.Handler and gets back with the flow sniffed.
type sniffingKey struct{}

// sniffing is a flow being sniffed: the rules it is matched by, its traffic and whether its target is known.
type sniffing struct {
	m     *Matcher
	t     Traffic
	known bool
}

// traffic returns the traffic of f, which the rules of m match, and whether its target is known: a backend that could not tell it gives an unspecified address with the port it was sent to.
func (h *Handler) traffic(m *Matcher, f netflow.Flow) (Traffic, bool) {
	src := f.Client()
	if h.Source != nil {
		src = h.Source(f)
	}
	t := Traffic{Network: Network(f.Network()), Dst: f.Target(), Src: src}
	if t.Dst.Addr().IsUnspecified() {
		return t, false
	}
	if m.Local() {
		isLocal := h.IsLocal
		if isLocal == nil {
			isLocal = machineAddrs.contains
		}
		t.Local = isLocal(t.Dst.Addr())
	}
	return t, true
}

// ruleOf returns the rule of m that captured t, a capture or a reject rule, and whether it knows one, unless t is to be sniffed first, which sniff reports, see Matcher.Find.
// A flow whose target is not known, known false, is matched by its port, its source and what sniffing found, see Matcher.OfPort.
func ruleOf(m *Matcher, t Traffic, known bool) (r Rule, ok, sniff bool) {
	if !known {
		return m.OfPort(t)
	}
	r, ok, sniff = m.Find(t)
	if !ok || !r.Action.Captures() {
		return Rule{}, false, sniff
	}
	return r, true, false
}

// machineAddrs are the addresses of the machine, which a rule of @local matches.
var machineAddrs = &localAddrs{list: net.InterfaceAddrs}

// localAddrsTTL is how long the addresses of the machine are taken for what they were when they were listed. Listing them asks the kernel about every interface, which takes longer than the rest of matching a flow many times over: they are listed at most once in that time, however many flows come. An address that is added or removed is known that long after.
const localAddrsTTL = time.Second

// localAddrs are the addresses of the machine, listed again once they are older than localAddrsTTL.
type localAddrs struct {
	// list lists the addresses, net.InterfaceAddrs; now is the clock, time.Now when nil. A test puts fakes in their place.
	list func() ([]net.Addr, error)
	now  func() time.Time

	// listed are the addresses as they were last listed, nil before the first time.
	listed atomic.Pointer[addrSnapshot]
	// listing is held by the goroutine that lists the addresses, the others go by those listed before meanwhile, if there are any.
	listing sync.Mutex
}

// addrSnapshot are the addresses of the machine, unmapped, as they were listed at a time.
type addrSnapshot struct {
	addrs map[netip.Addr]struct{}
	at    time.Time
}

// contains reports whether addr is an address of the machine.
func (l *localAddrs) contains(addr netip.Addr) bool {
	_, ok := l.snapshot().addrs[addr.Unmap()]
	return ok
}

// snapshot returns the addresses of the machine, listing them again when they are too old. A goroutine that finds another listing them goes by the old ones, unless there are none yet.
func (l *localAddrs) snapshot() *addrSnapshot {
	now := l.clock()
	s := l.listed.Load()
	if s != nil && now.Sub(s.at) < localAddrsTTL {
		return s
	}
	if s != nil {
		if !l.listing.TryLock() {
			return s
		}
	} else {
		l.listing.Lock()
	}
	defer l.listing.Unlock()
	// Another goroutine may have listed them while this one waited.
	if s := l.listed.Load(); s != nil && now.Sub(s.at) < localAddrsTTL {
		return s
	}
	s = &addrSnapshot{addrs: map[netip.Addr]struct{}{}, at: now}
	// A machine whose addresses cannot be listed has none a rule could match; it is asked again after localAddrsTTL.
	addrs, _ := l.list()
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			s.addrs[p.Addr().Unmap()] = struct{}{}
		}
	}
	l.listed.Store(s)
	return s
}

func (l *localAddrs) clock() time.Time {
	if l.now != nil {
		return l.now()
	}
	return time.Now()
}
