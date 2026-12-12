package netflow

import (
	"context"
	"strings"
	"testing"
)

func TestDomainMuxRoutesByMostLabels(t *testing.T) {
	var served []string
	m := NewDomainMux()
	m.Handle("", testNamed("any", &served))
	m.Handle("example.com", testNamed("example.com", &served))
	m.Handle("api.example.com", testNamed("api.example.com", &served))
	m.Handle("com", testNamed("com", &served))
	for _, tt := range []struct{ domain, want string }{
		{"example.com", "example.com"},
		{"www.example.com", "example.com"},
		{"a.b.example.com", "example.com"},
		{"api.example.com", "api.example.com"},
		{"v1.api.example.com", "api.example.com"},
		{"API.Example.COM.", "api.example.com"},
		{"notexample.com", "com"},
		{"example.org", "any"},
		{"", "any"},
	} {
		served = nil
		f := testFlowTo("tcp", "10.0.0.9:443")
		m.ServeFlow(WithDomain(t.Context(), tt.domain), f)
		if len(served) != 1 || served[0] != tt.want || f.rejected {
			t.Errorf("flow to %q served by %q, rejected %v; want %q", tt.domain, served, f.rejected, tt.want)
		}
	}
}

func TestDomainMuxRejectsWhatNoPatternMatches(t *testing.T) {
	var served []string
	m := NewDomainMux()
	m.Handle("example.com", testNamed("example.com", &served))
	for _, ctx := range []context.Context{t.Context(), WithDomain(t.Context(), "example.org"), WithDomain(t.Context(), "com")} {
		f := testFlowTo("tcp", "10.0.0.9:443")
		m.ServeFlow(ctx, f)
		if !f.rejected || len(served) != 0 {
			t.Errorf("flow to %q served by %q, rejected %v; want it rejected", Domain(ctx), served, f.rejected)
		}
	}
	var zero DomainMux
	f := testFlowTo("tcp", "10.0.0.9:443")
	zero.ServeFlow(WithDomain(t.Context(), "example.com"), f)
	if !f.rejected {
		t.Error("the zero DomainMux did not reject a flow")
	}
}

func TestDomainMuxHandlePanics(t *testing.T) {
	h := HandlerFunc(func(context.Context, Flow) {})
	for _, tt := range []struct {
		name string
		do   func(m *DomainMux)
		want string
	}{
		{"nil handler", func(m *DomainMux) { m.Handle("example.com", nil) }, "nil handler"},
		{"nil func", func(m *DomainMux) { m.HandleFunc("example.com", nil) }, "nil handler"},
		{"empty label", func(m *DomainMux) { m.Handle("a..com", h) }, "empty label"},
		{"leading dot", func(m *DomainMux) { m.Handle(".example.com", h) }, "empty label"},
		{"dot", func(m *DomainMux) { m.Handle(".", h) }, "empty domain"},
		{"wildcard", func(m *DomainMux) { m.Handle("*.example.com", h) }, "byte"},
		{"long label", func(m *DomainMux) { m.Handle(strings.Repeat("a", 64)+".com", h) }, "longer than 63"},
		{"twice", func(m *DomainMux) { m.Handle("example.com", h); m.Handle("Example.com.", h) }, "registered twice"},
		{"any twice", func(m *DomainMux) { m.Handle("", h); m.Handle("", h) }, "registered twice"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			defer func() {
				r := recover()
				if msg, _ := r.(string); !strings.Contains(msg, tt.want) {
					t.Errorf("panic %v, want one containing %q", r, tt.want)
				}
			}()
			tt.do(NewDomainMux())
		})
	}
}
