// Package relay assembles what the command of a capture serves its flows with:
// a [Config] of the handler that relays every flow to its target, mirrors the
// DNS queries, answers ICMP echo for addresses of its own, serves a ready page
// and logs every flow; the flags that set it; and [Track], which keeps the
// conns the handler opens to close them when the default interface of their
// network changes.
//
// A capture's command opens the capture, takes the dial and listen functions
// that keep its own conns out of it, and serves:
//
//	var cfg relay.Config
//	cfg.RegisterFlags(flag.CommandLine)
//	flag.Parse()
//	dial, listen := cfg.Track(ctx, dialer.DialContext, listenConfig.ListenPacket)
//	serve(ctx, cfg.Handler(dial, listen))
package relay

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	nethttp "net/http"
	"net/netip"
	"strconv"
	"time"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/defaultroute"
	"github.com/wzshiming/netflow/flowlog"
	"github.com/wzshiming/netflow/handler/dns"
	"github.com/wzshiming/netflow/handler/icmp"
	"github.com/wzshiming/netflow/handler/tcp"
	"github.com/wzshiming/netflow/handler/udp"
	"github.com/wzshiming/netflow/tracker"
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
	// an icmp.Echo, as those of a device that expects to be there.
	Echo []netip.Addr

	// ReadyPort, unless 0, is the port of the ready page, served at each of
	// ReadyAddrs: a client that reaches it is captured, and its flows served.
	ReadyPort  uint16
	ReadyAddrs []netip.Addr

	// ResetOnChange makes Track close the conns of a network when its default
	// interface changes, so that their clients reconnect through the new one.
	ResetOnChange bool
}

// RegisterFlags defines on fs the flags of c, with the defaults of a
// command: -dns, -dns-idle, -dns-cache-size, -dns-stale, -dns-failed-for,
// -tcp-half-close-idle, -udp-idle, -ready-port, 80, and -reset-on-change,
// true. With ICMP it defines -icmp-idle as well. The fields the flags leave
// alone are for the caller to set.
func (c *Config) RegisterFlags(fs *flag.FlagSet) {
	fs.Func("dns", "host:port of a DNS server mirrored, over TCP, for every DNS query to port 53, repeatable: a later one is asked when the earlier ones fail (default the server the query is addressed to)", func(v string) error {
		if err := checkHostPort(v); err != nil {
			return err
		}
		c.DNS = append(c.DNS, v)
		return nil
	})
	fs.DurationVar(&c.DNSIdle, "dns-idle", 0, "how long a DNS flow may idle, and a DNS query wait for its answer (0 means 10s)")
	fs.IntVar(&c.DNSCacheSize, "dns-cache-size", 0, "most DNS replies kept to answer later queries (0 means 4096, negative disables the cache)")
	fs.DurationVar(&c.DNSStale, "dns-stale", 0, "how long past its lifetime a kept DNS reply still answers while the server gives no new one (0 means 24h, negative not at all)")
	fs.DurationVar(&c.DNSFailedFor, "dns-failed-for", 0, "how long a -dns server that failed to answer is asked after the others (0 means 30s, negative not at all)")
	fs.DurationVar(&c.TCPHalfCloseIdle, "tcp-half-close-idle", 0, "how long a half-closed TCP connection may idle (0 means 60s)")
	fs.DurationVar(&c.UDPIdle, "udp-idle", 0, "how long a UDP session may idle (0 means 60s)")
	if c.ICMP {
		fs.DurationVar(&c.ICMPIdle, "icmp-idle", 0, "how long an ICMP echo session may idle (0 means 30s)")
	}
	c.ReadyPort = 80
	fs.Func("ready-port", "port of the ready page, 0 to serve none (default 80)", func(v string) error {
		n, err := strconv.ParseUint(v, 10, 16)
		if err != nil {
			return fmt.Errorf("%q is not a number from 0 to 65535", v)
		}
		c.ReadyPort = uint16(n)
		return nil
	})
	fs.BoolVar(&c.ResetOnChange, "reset-on-change", true, "close the TCP connections and UDP sessions of a family when its default interface changes, so that clients reconnect through the new one at once rather than hang until they time out")
}

// checkHostPort reports whether v is a host and a port from 1 to 65535.
func checkHostPort(v string) error {
	host, port, err := net.SplitHostPort(v)
	if err != nil {
		return err
	}
	if host == "" {
		return errors.New("missing host")
	}
	if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
		return fmt.Errorf("port %q is not a number from 1 to 65535", port)
	}
	return nil
}

// Handler returns the handler c describes, relaying every flow through dial
// and the UDP sessions full cone through listen, and logging every flow with
// the log package, whichever handler serves it, and what dial and listen fail
// to open.
//
// A ready page it serves is served for as long as the process runs.
func (c Config) Handler(dial netflow.DialFunc, listen netflow.ListenPacketFunc) netflow.Handler {
	dial, listen = flowlog.DialContext(dial, nil), flowlog.ListenPacket(listen, nil)
	m := netflow.NewServeMux()
	if c.ICMP {
		m.Handle("icmp", "", &icmp.Handler{ListenConfig: c.ICMPListenConfig, IdleTimeout: c.ICMPIdle})
	}
	for _, addr := range c.Echo {
		m.Handle("icmp", addr.String(), icmp.Echo{IdleTimeout: c.ICMPIdle})
	}
	m.Handle("tcp", "", &tcp.Handler{DialContext: dial, HalfCloseTimeout: c.TCPHalfCloseIdle})
	m.Handle("udp", "", &udp.Handler{DialContext: dial, ListenPacket: listen, IdleTimeout: c.UDPIdle})
	mirror := &dns.Handler{DialContext: dial, Upstreams: c.DNS, FailTimeout: c.DNSFailedFor, IdleTimeout: c.DNSIdle, CacheSize: c.DNSCacheSize, MaxStale: c.DNSStale}
	m.Handle("udp", ":53", mirror)
	m.Handle("tcp", ":53", mirror)
	if c.ReadyPort != 0 && len(c.ReadyAddrs) > 0 {
		ready := netflow.NewListener()
		for _, addr := range c.ReadyAddrs {
			m.Handle("tcp", netip.AddrPortFrom(addr, c.ReadyPort).String(), ready)
		}
		go (&nethttp.Server{Handler: nethttp.HandlerFunc(serveReady), ReadHeaderTimeout: 10 * time.Second}).Serve(ready)
	}
	return flowlog.Handler(m, nil)
}

// ReadyURLs returns the URLs of the ready page, one for each of ReadyAddrs, none without a ReadyPort.
func (c Config) ReadyURLs() []string {
	if c.ReadyPort == 0 {
		return nil
	}
	urls := make([]string, len(c.ReadyAddrs))
	for i, addr := range c.ReadyAddrs {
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
// as ctx lasts, logs each change of a network's default interface and, with
// ResetOnChange, closes the conns of that network, which the old interface no
// longer carries.
func (c Config) Track(ctx context.Context, dial netflow.DialFunc, listen netflow.ListenPacketFunc) (netflow.DialFunc, netflow.ListenPacketFunc) {
	relayed := new(tracker.Tracker)
	changes, err := defaultroute.Watch(ctx)
	if err != nil {
		log.Printf("warning: not watching default interface changes: %v", err)
	} else {
		go func() {
			for change := range changes {
				if !c.ResetOnChange {
					log.Printf("%s", change)
					continue
				}
				n, _ := relayed.CloseNetwork(change.Network)
				log.Printf("%s: closed %d connections and sessions", change, n)
			}
		}()
	}
	return relayed.DialContext(dial), relayed.ListenPacket(listen)
}
