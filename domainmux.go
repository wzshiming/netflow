package netflow

import (
	"context"
	"fmt"
	"strings"
	"sync"
)

// DomainMux is a flow multiplexer by domain name. It dispatches each flow by
// the domain its ctx carries, as [Domain] returns it, to the handler whose
// pattern matches it, and rejects a flow that no pattern matches.
//
// The domain of a flow is what its client asked for and its destination
// address does not tell: a handler of package sniff, serving the flows before
// the handlers of a [ServeMux] do, finds it in the first bytes of a flow:
//
//	domains := netflow.NewDomainMux()
//	domains.Handle("example.com", direct)
//	domains.Handle("", proxied)
//	mux.Handle("tcp", "", domains)
//	h := &sniff.Handler{Handler: mux}
//
// # Patterns
//
// A pattern is one of
//
//	""             any flow, whether it has a domain or not
//	example.com    the domain example.com and every domain under it
//
// A domain is matched without regard to case or to a trailing dot, and the
// pattern of the most labels that matches wins: a flow to api.example.com goes
// to the pattern "api.example.com" before "example.com", and to "" only if no
// other pattern matches. A flow without a domain goes to "".
//
// A DomainMux is a [Handler], so one can serve a pattern of a [ServeMux], and a
// ServeMux one of a DomainMux, to dispatch the flows of a domain by their
// network and destination.
//
// The zero value is a DomainMux with no patterns, ready to use. A DomainMux
// must not be copied after first use.
type DomainMux struct {
	mu       sync.RWMutex
	handlers map[string]Handler
	// any is the handler of the pattern "", nil if none.
	any Handler
}

// NewDomainMux allocates and returns a new [DomainMux], which rejects every
// flow until a handler is registered.
func NewDomainMux() *DomainMux {
	return &DomainMux{}
}

// HandleFunc registers the handler function for the flows whose domain
// matches pattern, as [DomainMux.Handle] does.
func (m *DomainMux) HandleFunc(pattern string, handler func(context.Context, Flow)) {
	if handler == nil {
		panic(fmt.Sprintf("netflow: DomainMux.HandleFunc of a nil handler for %q", pattern))
	}
	m.Handle(pattern, HandlerFunc(handler))
}

// Handle registers the handler for the flows whose domain matches pattern. It
// panics on a nil handler, an invalid pattern, or a pattern already
// registered.
func (m *DomainMux) Handle(pattern string, h Handler) {
	if h == nil {
		panic(fmt.Sprintf("netflow: DomainMux.Handle of a nil handler for %q", pattern))
	}
	domain, err := parseDomainPattern(pattern)
	if err != nil {
		panic(fmt.Sprintf("netflow: DomainMux.Handle of pattern %q: %v", pattern, err))
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if domain == "" {
		if m.any != nil {
			panic(fmt.Sprintf("netflow: DomainMux.Handle of pattern %q registered twice", pattern))
		}
		m.any = h
		return
	}
	if _, ok := m.handlers[domain]; ok {
		panic(fmt.Sprintf("netflow: DomainMux.Handle of pattern %q registered twice", pattern))
	}
	if m.handlers == nil {
		m.handlers = make(map[string]Handler)
	}
	m.handlers[domain] = h
}

// parseDomainPattern returns the domain of pattern in the form a flow's domain is looked up in, "" for any.
func parseDomainPattern(pattern string) (string, error) {
	if pattern == "" {
		return "", nil
	}
	domain := normalizeDomain(pattern)
	if domain == "" {
		return "", fmt.Errorf("empty domain")
	}
	for label := range strings.SplitSeq(domain, ".") {
		if label == "" {
			return "", fmt.Errorf("empty label")
		}
		if len(label) > 63 {
			return "", fmt.Errorf("label %q longer than 63 bytes", label)
		}
		for _, c := range []byte(label) {
			if !('a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '-' || c == '_') {
				return "", fmt.Errorf("label %q has byte %q, want letters, digits, '-' and '_'", label, c)
			}
		}
	}
	return domain, nil
}

// normalizeDomain returns domain in lower case without a trailing dot.
func normalizeDomain(domain string) string {
	return strings.ToLower(strings.TrimSuffix(domain, "."))
}

// ServeFlow dispatches f to the handler whose pattern matches the domain ctx
// carries, as [Domain] returns it, and rejects it if none does.
func (m *DomainMux) ServeFlow(ctx context.Context, f Flow) {
	if h := m.handler(Domain(ctx)); h != nil {
		h.ServeFlow(ctx, f)
		return
	}
	f.Reject()
}

// handler returns the handler of the pattern of the most labels that matches domain, else that of "".
func (m *DomainMux) handler(domain string) Handler {
	domain = normalizeDomain(domain)
	m.mu.RLock()
	defer m.mu.RUnlock()
	for domain != "" {
		if h, ok := m.handlers[domain]; ok {
			return h
		}
		_, parent, found := strings.Cut(domain, ".")
		if !found {
			break
		}
		domain = parent
	}
	return m.any
}
