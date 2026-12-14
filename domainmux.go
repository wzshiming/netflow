package netflow

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/wzshiming/netflow/internal/domainname"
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
//	""               any flow, whether it has a domain or not
//	example.com      the domain example.com alone
//	*.example.com    every domain under example.com
//	*                every domain
//
// as the rules of package rule write the domains they match: labels of
// lower-case letters, digits, "-" and "_", and "*", which matches any
// characters, dots included. A domain and those under it are two patterns,
// "example.com" and "*.example.com", which may have the same handler.
//
// A domain is matched without regard to case or to a trailing dot. A pattern
// without "*" that is the domain wins; else, of the patterns with "*" that
// match it, the one with the most characters other than "*" does, the first
// registered of those with as many: a flow to v1.api.example.com goes to the
// pattern "*.api.example.com" before "*.example.com", and to "" only if no
// other pattern matches. A flow without a domain goes to "".
//
// A DomainMux is a [Handler], so one can serve a pattern of a [ServeMux], and a
// ServeMux one of a DomainMux, to dispatch the flows of a domain by their
// network and destination.
//
// The zero value is a DomainMux with no patterns, ready to use. A DomainMux
// must not be copied after first use.
type DomainMux struct {
	mu sync.RWMutex
	// handlers are the handlers of the patterns without "*", by domain.
	handlers map[string]Handler
	// wild are the patterns with "*", the one of the most characters other
	// than "*" first, and of those with as many the first registered.
	wild []wildPattern
	// any is the handler of the pattern "", nil if none.
	any Handler
}

// wildPattern is a pattern with "*" and its handler.
type wildPattern struct {
	pattern string
	h       Handler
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
	if pattern != "" {
		if err := domainname.CheckPattern(pattern); err != nil {
			panic(fmt.Sprintf("netflow: DomainMux.Handle of pattern %q: %v", pattern, err))
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	switch {
	case pattern == "":
		if m.any != nil {
			panic(`netflow: DomainMux.Handle of pattern "" registered twice`)
		}
		m.any = h
	case strings.Contains(pattern, "*"):
		if slices.ContainsFunc(m.wild, func(w wildPattern) bool { return w.pattern == pattern }) {
			panic(fmt.Sprintf("netflow: DomainMux.Handle of pattern %q registered twice", pattern))
		}
		// After the patterns of as many characters other than "*" or more.
		i := slices.IndexFunc(m.wild, func(w wildPattern) bool {
			return domainname.Literal(w.pattern) < domainname.Literal(pattern)
		})
		if i < 0 {
			i = len(m.wild)
		}
		m.wild = slices.Insert(m.wild, i, wildPattern{pattern, h})
	default:
		if _, ok := m.handlers[pattern]; ok {
			panic(fmt.Sprintf("netflow: DomainMux.Handle of pattern %q registered twice", pattern))
		}
		if m.handlers == nil {
			m.handlers = make(map[string]Handler)
		}
		m.handlers[pattern] = h
	}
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

// handler returns the handler of the pattern that matches domain, see
// DomainMux, else that of "".
func (m *DomainMux) handler(domain string) Handler {
	domain = domainname.Normalize(domain)
	m.mu.RLock()
	defer m.mu.RUnlock()
	if domain == "" {
		return m.any
	}
	if h, ok := m.handlers[domain]; ok {
		return h
	}
	for _, w := range m.wild {
		if domainname.Match(w.pattern, domain) {
			return w.h
		}
	}
	return m.any
}
