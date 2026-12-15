// Package relay assembles the handler a capture serves its flows with: a
// [Config] of the handler that relays every flow to its target, mirrors the
// DNS queries, answers ICMP echo for addresses of its own, serves a ready page
// and logs every flow; and [Config.Track], which keeps the conns the handler
// opens to close them when the default interface of their network changes.
//
// Config is plain data: its zero value is a working relay, and how a program
// fills it in, from flags, a file or code, is the program's own. A capture
// takes the dial and listen functions that keep its own conns out of it, and
// serves:
//
//	cfg := relay.Config{ReadyPort: 80, ReadyAddrs: addrs, ResetOnChange: true}
//	dial, listen := cfg.Track(ctx, dialer.DialContext, listenConfig.ListenPacket)
//	serve(ctx, cfg.Handler(dial, listen))
//
// Package github.com/wzshiming/netflow/flags fills a Config in from
// command-line flags.
package relay

import (
	"context"
	"fmt"
	"io"
	"net"
	nethttp "net/http"
	"net/netip"
	"slices"
	"time"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/defaultroute"
	"github.com/wzshiming/netflow/flowlog"
	"github.com/wzshiming/netflow/handler/dns"
	"github.com/wzshiming/netflow/handler/icmp"
	"github.com/wzshiming/netflow/handler/tcp"
	"github.com/wzshiming/netflow/handler/udp"
	"github.com/wzshiming/netflow/sniff"
)

// Config describes the handler of [Config.Handler]. Its zero value relays the
// TCP and UDP flows with the defaults of their handlers, serves no ICMP and no
// ready page, and mirrors each DNS query of port 53 to the server it is
// addressed to.
type Config struct {
	// DNS are the host:port of the DNS servers mirrored, over TCP, for every
	// DNS query to port 53, the next asked when one fails; empty mirrors the
	// server each query is addressed to.
	DNS []string
	// DNSIdle, DNSStale, DNSFailedFor and DNSCacheSize are the IdleTimeout,
	// MaxStale, FailTimeout and CacheSize of the dns.Handler.
	DNSIdle, DNSStale, DNSFailedFor time.Duration
	DNSCacheSize                    int
	// DNSFilterA and DNSFilterAAAA answer the DNS queries without IPv4,
	// and IPv6, addresses, as dns.FilterA and dns.FilterAAAA do, so that
	// clients connect over the other family alone: for a network or proxy
	// out that lacks one. They wrap DNSMiddleware.
	DNSFilterA, DNSFilterAAAA bool
	// DNSMiddleware is the Middleware of the dns.Handler, which wraps how
	// it answers each DNS query, the first outermost: it may answer a query
	// itself, as dns.FilterAAAA does, change it, as to ask other servers,
	// or change the reply. Unlike the other fields it can only be set in
	// code.
	DNSMiddleware []dns.Middleware
	// RefuseIPv4 and RefuseIPv6 refuse at once every flow to an IPv4, and
	// IPv6, address but those to port 53, a TCP flow with a reset, rather
	// than relay it: for a network or proxy out that lacks the family, where
	// such a flow fails all the same, only later, once a capture that opens
	// a client's connection before its target is dialled kept the client on
	// that address rather than on to one of the other family. An
	// IPv4-mapped address is taken as IPv4. They go with DNSFilterA and
	// DNSFilterAAAA, which keep the addresses of the family from the
	// clients, and refuse those they have from elsewhere, a literal or an
	// answer cached before. A refused flow is logged, and refused before
	// Sniff would accept it.
	RefuseIPv4, RefuseIPv6 bool
	// TCPHalfCloseIdle is the HalfCloseTimeout of the tcp.Handler, UDPIdle
	// the IdleTimeout of the udp.Handler.
	TCPHalfCloseIdle, UDPIdle time.Duration

	// ICMP relays the ICMP echo flows with an icmp.Handler that opens its
	// sockets with ICMPListenConfig; without it ICMP flows are rejected.
	ICMP             bool
	ICMPListenConfig *net.ListenConfig
	// ICMPIdle is the IdleTimeout of the ICMP handlers.
	ICMPIdle time.Duration
	// Echo are the addresses whose ICMP echo the handler answers itself, with
	// an icmp.Echo, as those of a device that expects to be there. An
	// IPv4-mapped address is taken as IPv4, a repeated address once, and an
	// invalid address or one with a zone is logged and skipped.
	Echo []netip.Addr

	// ReadyPort, unless 0, is the port of the ready page, served at each of
	// ReadyAddrs: a client that reaches it is captured, and its flows served.
	// ReadyAddrs are taken as Echo is.
	ReadyPort  uint16
	ReadyAddrs []netip.Addr
	// ReadyPage serves the requests to the ready page; nil answers / with
	// "ready" and any other path with 404.
	ReadyPage nethttp.Handler

	// Sniff has the handler find the domain of each TCP flow and UDP
	// session in what its client sends first, with a sniff.Handler of
	// timeout SniffTimeout, before it is dispatched and logged: the flows
	// are then logged with the domain they are for. A TCP flow is then
	// accepted before its target is dialled, so a target that cannot be
	// reached resets the client once it connected, rather than refuse its
	// connection, and a protocol whose server speaks first waits
	// SniffTimeout to be served.
	Sniff        bool
	SniffTimeout time.Duration

	// WrapConn, unless nil, wraps the conn of every flow the handler
	// accepts, as netflow.WrapConnHandler does, within what logs the flow:
	// to count, watch or change what every flow carries. Unlike most fields
	// it can only be set in code.
	WrapConn func(f netflow.Flow, conn net.Conn) net.Conn

	// ResetOnChange makes Track close the conns of a network when its default
	// interface changes, so that their clients reconnect through the new one.
	ResetOnChange bool

	// Logger logs every flow, what dial and listen fail to open, and each
	// change of a default interface; nil logs with [log.Default].
	Logger flowlog.Logger
}

// Handler returns the handler c describes, relaying every flow through dial
// and the UDP sessions full cone through listen, and logging with c.Logger
// every flow, whichever handler serves it, and what dial and listen fail to
// open. With Sniff, each flow is sniffed first, and its domain logged and
// carried by the ctx of the dial for it, as [netflow.Domain] returns it. A nil dial or listen dials or listens with the zero [net.Dialer] or
// [net.ListenConfig].
//
// A listen of udp.Proxied relays the UDP sessions through the conns of a
// dialer instead, as through a proxy, and one of udp.Split sends the sessions
// of the datagrams its match reports, such as those of a VPN tunnel, another way.
//
// A ready page it serves is served for as long as the process runs.
func (c Config) Handler(dial netflow.DialFunc, listen netflow.ListenPacketFunc) netflow.Handler {
	dial, listen = flowlog.DialContext(dial, c.Logger), flowlog.ListenPacket(listen, c.Logger)
	logger := flowlog.OrDefault(c.Logger)
	echo, skipped := usable(c.Echo)
	for _, addr := range skipped {
		logger.Println(fmt.Sprintf("warning: not answering ICMP echo at %q: not an address without a zone", addr))
	}
	ready, skipped := usable(c.ReadyAddrs)
	if c.ReadyPort != 0 {
		for _, addr := range skipped {
			logger.Println(fmt.Sprintf("warning: not serving the ready page at %q: not an address without a zone", addr))
		}
	}
	m := netflow.NewServeMux()
	if c.ICMP {
		m.Handle("icmp", "", &icmp.Handler{ListenConfig: c.ICMPListenConfig, IdleTimeout: c.ICMPIdle})
	}
	for _, addr := range echo {
		m.Handle("icmp", addr.String(), icmp.Echo{IdleTimeout: c.ICMPIdle})
	}
	m.Handle("tcp", "", &tcp.Handler{DialContext: dial, HalfCloseTimeout: c.TCPHalfCloseIdle})
	m.Handle("udp", "", &udp.Handler{ListenPacket: listen, IdleTimeout: c.UDPIdle})
	var middleware []dns.Middleware
	if c.DNSFilterA {
		middleware = append(middleware, dns.FilterA(nil))
	}
	if c.DNSFilterAAAA {
		middleware = append(middleware, dns.FilterAAAA(nil))
	}
	middleware = append(middleware, c.DNSMiddleware...)
	mirror := &dns.Handler{DialContext: dial, Upstreams: c.DNS, FailTimeout: c.DNSFailedFor, IdleTimeout: c.DNSIdle, CacheSize: c.DNSCacheSize, MaxStale: c.DNSStale, Middleware: middleware}
	m.Handle("udp", ":53", mirror)
	m.Handle("tcp", ":53", mirror)
	if c.ReadyPort != 0 && len(ready) > 0 {
		page := netflow.NewListener()
		for _, addr := range ready {
			m.Handle("tcp", netip.AddrPortFrom(addr, c.ReadyPort).String(), page)
		}
		handler := c.ReadyPage
		if handler == nil {
			handler = nethttp.HandlerFunc(serveReady)
		}
		go (&nethttp.Server{Handler: handler, ReadHeaderTimeout: 10 * time.Second}).Serve(page)
	}
	var served netflow.Handler = m
	if c.WrapConn != nil {
		served = netflow.WrapConnHandler(m, c.WrapConn)
	}
	h := flowlog.Handler(served, c.Logger)
	if c.Sniff {
		h = &sniff.Handler{Handler: h, Timeout: c.SniffTimeout}
	}
	if c.RefuseIPv4 || c.RefuseIPv6 {
		// Outside Sniff, which would accept a TCP flow first, and logged as rejected.
		h = refuseFamilies(h, flowlog.Handler(netflow.RejectHandler(), c.Logger), c.RefuseIPv4, c.RefuseIPv6)
	}
	return h
}

// RefuseFamilies returns a handler that serves each flow with next but those
// to an address of a family kept out, IPv4 with noIPv4 and IPv6 with noIPv6,
// which it rejects at once, a TCP flow with a reset, as [Config.RefuseIPv4]
// and RefuseIPv6 do: such an address comes from elsewhere than the DNS
// filtered of it, a literal or an answer cached before, and a way out that
// has no route to it fails the flow all the same, only later, once a capture
// that opens the client's connection before its target is dialled kept the
// client on that address rather than on to one of the other family. An
// IPv4-mapped address is taken as IPv4. The flows to port 53, those of the
// DNS servers, are served by next as ever.
//
// It refuses a flow before what it wraps sees it, so that it wraps a
// sniff.Handler, which would accept a TCP flow first, rather than serve one.
func RefuseFamilies(next netflow.Handler, noIPv4, noIPv6 bool) netflow.Handler {
	return refuseFamilies(next, netflow.RejectHandler(), noIPv4, noIPv6)
}

// refuseFamilies is RefuseFamilies, serving the flows it refuses with refuse.
func refuseFamilies(next, refuse netflow.Handler, noIPv4, noIPv6 bool) netflow.Handler {
	return netflow.HandlerFunc(func(ctx context.Context, f netflow.Flow) {
		target := f.Target()
		addr := target.Addr().Unmap()
		if target.Port() != 53 && (addr.Is4() && noIPv4 || addr.Is6() && noIPv6) {
			refuse.ServeFlow(ctx, f)
			return
		}
		next.ServeFlow(ctx, f)
	})
}

// usable returns, in order, the addresses of addrs a pattern of a ServeMux can name, each once and an IPv4-mapped one as IPv4, and those it cannot, the invalid ones and those with a zone.
func usable(addrs []netip.Addr) (kept, skipped []netip.Addr) {
	for _, addr := range addrs {
		addr = addr.Unmap()
		switch {
		case !addr.IsValid() || addr.Zone() != "":
			skipped = append(skipped, addr)
		case !slices.Contains(kept, addr):
			kept = append(kept, addr)
		}
	}
	return kept, skipped
}

// ReadyURLs returns the URLs of the ready page, one for each address of
// ReadyAddrs it is served at, and none without a ReadyPort.
func (c Config) ReadyURLs() []string {
	if c.ReadyPort == 0 {
		return nil
	}
	ready, _ := usable(c.ReadyAddrs)
	urls := make([]string, len(ready))
	for i, addr := range ready {
		host := netip.AddrPortFrom(addr, c.ReadyPort).String()
		if c.ReadyPort == 80 {
			host = addr.String()
			if addr.Is6() {
				host = "[" + host + "]"
			}
		}
		urls[i] = "http://" + host + "/"
	}
	return urls
}

// serveReady answers a request for / with the page that says the traffic is captured and its flows served, which a client reaches only through the capture.
func serveReady(w nethttp.ResponseWriter, r *nethttp.Request) {
	if r.URL.Path != "/" {
		nethttp.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	io.WriteString(w, "ready\n")
}

// Track returns dial and listen keeping the conns they open, and, for as long
// as ctx lasts, logs with c.Logger each change of a network's default
// interface and, with ResetOnChange, closes the conns of that network, which
// the old interface no longer carries. Without ResetOnChange, or where the
// changes cannot be watched, nothing closes the conns, and Track returns dial
// and listen as they are.
func (c Config) Track(ctx context.Context, dial netflow.DialFunc, listen netflow.ListenPacketFunc) (netflow.DialFunc, netflow.ListenPacketFunc) {
	logger := flowlog.OrDefault(c.Logger)
	changes, err := defaultroute.Watch(ctx)
	if err != nil {
		logger.Println(fmt.Sprintf("warning: not watching default interface changes: %v", err))
		return dial, listen
	}
	if !c.ResetOnChange {
		go func() {
			for change := range changes {
				logger.Println(change.String())
			}
		}()
		return dial, listen
	}
	relayed := new(tracker)
	go func() {
		for change := range changes {
			n, _ := relayed.CloseNetwork(change.Network)
			logger.Println(fmt.Sprintf("%s: closed %d connections and sessions", change, n))
		}
	}()
	return relayed.DialContext(dial), relayed.ListenPacket(listen)
}
