package rule

import (
	"context"
	"net/netip"
	"testing"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/flowtest"
)

func TestMux(t *testing.T) {
	var served []string
	handler := func(name string) netflow.Handler {
		return netflow.HandlerFunc(func(context.Context, netflow.Flow) { served = append(served, name) })
	}
	m := &Mux{}
	m.Handle("office", handler("office"))
	m.HandleFunc("dns-v4", handler("dns-v4").ServeFlow)
	m.Handle("", handler("any"))

	for _, test := range []struct{ name, want string }{
		{"office", "office"},
		{"dns-v4", "dns-v4"},
		{"other", "any"},
		{"", "any"},
		// Names are matched as they are written.
		{"Office", "any"},
	} {
		served = nil
		ctx := context.Background()
		if test.name != "" {
			ctx = WithName(ctx, test.name)
		}
		f := flowtest.NewFlow("tcp", netip.MustParseAddrPort("192.0.2.1:443"), netip.MustParseAddrPort("127.0.0.1:50000"), nil)
		m.ServeFlow(ctx, f)
		if len(served) != 1 || served[0] != test.want || f.Rejected() {
			t.Errorf("the flow of the rule %q was served by %q, rejected %v; want %q", test.name, served, f.Rejected(), test.want)
		}
	}
}

func TestMuxRejectsWhatNoPatternMatches(t *testing.T) {
	var m Mux
	m.Handle("office", netflow.HandlerFunc(func(context.Context, netflow.Flow) { t.Error("the flow of another rule was served") }))
	for _, name := range []string{"", "home"} {
		ctx := context.Background()
		if name != "" {
			ctx = WithName(ctx, name)
		}
		f := flowtest.NewFlow("udp", netip.MustParseAddrPort("192.0.2.1:53"), netip.MustParseAddrPort("127.0.0.1:50000"), nil)
		m.ServeFlow(ctx, f)
		if !f.Rejected() {
			t.Errorf("the flow of the rule %q was not rejected", name)
		}
	}
}

func TestMuxPanics(t *testing.T) {
	h := netflow.RejectHandler()
	for _, test := range []struct {
		name string
		do   func(m *Mux)
	}{
		{"nil handler", func(m *Mux) { m.Handle("office", nil) }},
		{"nil func", func(m *Mux) { m.HandleFunc("office", nil) }},
		{"invalid name", func(m *Mux) { m.Handle("of fice", h) }},
		{"twice", func(m *Mux) { m.Handle("office", h); m.Handle("office", h) }},
		{"any twice", func(m *Mux) { m.Handle("", h); m.Handle("", h) }},
	} {
		t.Run(test.name, func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Error("no panic")
				}
			}()
			test.do(&Mux{})
		})
	}
}
