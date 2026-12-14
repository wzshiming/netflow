package netflow

import (
	"context"
	"strings"
	"testing"
)

func TestDomainMuxRoutesByPattern(t *testing.T) {
	var served []string
	m := NewDomainMux()
	m.Handle("", testNamed("any", &served))
	m.Handle("example.com", testNamed("example.com", &served))
	m.Handle("*.example.com", testNamed("*.example.com", &served))
	m.Handle("*.api.example.com", testNamed("*.api.example.com", &served))
	m.Handle("api.example.com", testNamed("api.example.com", &served))
	m.Handle("*.com", testNamed("*.com", &served))
	m.Handle("cdn*.example.net", testNamed("cdn*.example.net", &served))
	// As many characters other than "*" as the one before: the first registered wins.
	m.Handle("*.example.net", testNamed("*.example.net", &served))
	for _, tt := range []struct{ domain, want string }{
		{"example.com", "example.com"},
		{"www.example.com", "*.example.com"},
		{"a.b.example.com", "*.example.com"},
		{"api.example.com", "api.example.com"},
		{"v1.api.example.com", "*.api.example.com"},
		{"API.Example.COM.", "api.example.com"},
		{"V1.API.Example.COM.", "*.api.example.com"},
		{"notexample.com", "*.com"},
		{"cdn1.example.net", "cdn*.example.net"},
		{"www.example.net", "*.example.net"},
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

// A pattern of a domain matches that domain alone, and "*" every domain, but no flow without one.
func TestDomainMuxMatchesADomainAlone(t *testing.T) {
	var served []string
	m := NewDomainMux()
	m.Handle("example.com", testNamed("example.com", &served))
	m.Handle("*", testNamed("*", &served))
	for _, tt := range []struct{ domain, want string }{
		{"example.com", "example.com"},
		{"www.example.com", "*"},
		{"localhost", "*"},
		{"", ""},
	} {
		served = nil
		f := testFlowTo("tcp", "10.0.0.9:443")
		m.ServeFlow(WithDomain(t.Context(), tt.domain), f)
		if tt.want == "" {
			if !f.rejected || len(served) != 0 {
				t.Errorf("flow to %q served by %q, rejected %v; want it rejected", tt.domain, served, f.rejected)
			}
			continue
		}
		if len(served) != 1 || served[0] != tt.want {
			t.Errorf("flow to %q served by %q, want %q", tt.domain, served, tt.want)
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
		{"leading dot", func(m *DomainMux) { m.Handle(".example.com", h) }, "starts with a dot"},
		{"trailing dot", func(m *DomainMux) { m.Handle("example.com.", h) }, "ends with a dot"},
		{"dot", func(m *DomainMux) { m.Handle(".", h) }, "dot"},
		{"upper case", func(m *DomainMux) { m.Handle("Example.com", h) }, "lower case"},
		{"number", func(m *DomainMux) { m.Handle("192.0.2.1", h) }, "number"},
		{"long label", func(m *DomainMux) { m.Handle(strings.Repeat("a", 64)+".com", h) }, "longer than 63"},
		{"twice", func(m *DomainMux) { m.Handle("example.com", h); m.Handle("example.com", h) }, "registered twice"},
		{"wildcard twice", func(m *DomainMux) { m.Handle("*.example.com", h); m.Handle("*.example.com", h) }, "registered twice"},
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
