package rule

import (
	"context"
	"fmt"
	"sync"

	"github.com/wzshiming/netflow"
)

// Mux is a flow multiplexer by the rule that captured the flow. It dispatches each flow by the Name of that rule, as NameOf returns it, to the handler of that name, and rejects a flow whose name has no handler, unless the pattern "" has one.
//
//	var mux rule.Mux
//	mux.Handle("office", officeProxy)
//	mux.Handle("", direct)
//
// serves the flows of the rule office=tcp->10.0.0.0/8 by officeProxy, and the others by direct, as the Capture of a Handler.
//
// A pattern is the Name of a rule, such as "office" for the rule office=tcp->10.0.0.0/8, or "" for any flow: those of the rules without a name, and those of a name no other pattern has.
//
// A Mux is a netflow.Handler, so one can serve a pattern of a netflow.ServeMux or of a netflow.DomainMux, and they a pattern of a Mux, to dispatch the flows of a rule by their network, destination or domain.
//
// The zero value is a Mux with no patterns, which rejects every flow, ready to use. A Mux must not be copied after first use.
type Mux struct {
	mu       sync.RWMutex
	handlers map[string]netflow.Handler
	// any is the handler of the pattern "", nil if none.
	any netflow.Handler
}

// HandleFunc registers the handler function for the flows of the rule named pattern, as Handle does.
func (m *Mux) HandleFunc(pattern string, handler func(context.Context, netflow.Flow)) {
	if handler == nil {
		panic(fmt.Sprintf("rule: Mux.HandleFunc of a nil handler for %q", pattern))
	}
	m.Handle(pattern, netflow.HandlerFunc(handler))
}

// Handle registers the handler for the flows of the rule named pattern, or of any rule for "". It panics on a nil handler, a pattern that is no Name of a rule, or a pattern already registered.
func (m *Mux) Handle(pattern string, h netflow.Handler) {
	if h == nil {
		panic(fmt.Sprintf("rule: Mux.Handle of a nil handler for %q", pattern))
	}
	if pattern != "" {
		if err := CheckName(pattern); err != nil {
			panic(fmt.Sprintf("rule: Mux.Handle of pattern %q: %v", pattern, err))
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if pattern == "" {
		if m.any != nil {
			panic(`rule: Mux.Handle of pattern "" registered twice`)
		}
		m.any = h
		return
	}
	if _, ok := m.handlers[pattern]; ok {
		panic(fmt.Sprintf("rule: Mux.Handle of pattern %q registered twice", pattern))
	}
	if m.handlers == nil {
		m.handlers = make(map[string]netflow.Handler)
	}
	m.handlers[pattern] = h
}

// ServeFlow dispatches the flow to the handler of the name of its rule, see Mux.
func (m *Mux) ServeFlow(ctx context.Context, f netflow.Flow) {
	m.handler(NameOf(ctx)).ServeFlow(ctx, f)
}

// handler returns the handler of the flows of the rule named name.
func (m *Mux) handler(name string) netflow.Handler {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if h, ok := m.handlers[name]; ok {
		return h
	}
	if m.any != nil {
		return m.any
	}
	return netflow.RejectHandler()
}
