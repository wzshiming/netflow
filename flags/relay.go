// Package flags defines the command-line flags the commands built on netflow
// share, as tproxy and tun, and the kinds of flag they share, so that each
// flag reads and works the same in all.
package flags

import (
	"errors"
	"flag"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"

	"github.com/wzshiming/netflow/relay"
	"github.com/wzshiming/netflow/rule"
)

// Relay defines on fs the flags that fill in the relay.Config c, each named
// after what it sets: -dns, -dns-idle, -dns-cache-size, -dns-stale,
// -dns-failed-for, -dns-filter-ipv4, -dns-filter-ipv6, -sniff,
// -sniff-timeout, -tcp-half-close-idle, -udp-idle, -icmp-idle, -ready-port
// and -reset-on-change. It defines -icmp-idle only when c.ICMP is set, so a
// program that relays ICMP sets it first, and it sets c.ReadyPort to 80 and
// c.ResetOnChange to true, the defaults of their flags.
//
// A program may change the usage of a flag after, through fs.Lookup, to tell
// what it does there besides.
func Relay(fs *flag.FlagSet, c *relay.Config) {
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
	fs.BoolVar(&c.DNSFilterA, "dns-filter-ipv4", false, "answer DNS queries without IPv4 addresses, so that clients connect over IPv6 alone: for a network or proxy out that has no IPv4 (A queries get no records, A records and ipv4hint are taken out of other replies)")
	fs.BoolVar(&c.DNSFilterAAAA, "dns-filter-ipv6", false, "answer DNS queries without IPv6 addresses, so that clients connect over IPv4 alone: for a network or proxy out that has no IPv6 (AAAA queries get no records, AAAA records and ipv6hint are taken out of other replies)")
	fs.BoolVar(&c.Sniff, "sniff", false, "find the domain of each TCP flow and UDP session in what its client sends first, the server name of TLS and QUIC or the Host of HTTP, and log the flow with it; a TCP flow is then accepted before its target is dialled, and a protocol whose server speaks first waits -sniff-timeout to be served")
	fs.DurationVar(&c.SniffTimeout, "sniff-timeout", 0, "how long -sniff waits for the client to send what tells the domain (0 means 300ms)")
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

// checkHostPort reports why v is not the host:port of a -dns server.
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

// CheckDNS reports a flag of fs named after dns, a -dns flag of Relay, that
// was set while no rule of rules captures the DNS queries over UDP, those to
// port 53: the flags apply to the queries the rules capture, and would change
// nothing. example, unless empty, ends the error, such as
// "-rule 'udp->53' -rule default".
func CheckDNS(fs *flag.FlagSet, rules []rule.Rule, example string) error {
	var set []string
	fs.Visit(func(f *flag.Flag) {
		if strings.HasPrefix(f.Name, "dns") {
			set = append(set, "-"+f.Name)
		}
	})
	if len(set) == 0 {
		return nil
	}
	captures := slices.ContainsFunc(rules, func(r rule.Rule) bool {
		return r.Action == rule.Capture && r.Network.Matches(rule.UDP) &&
			(len(r.Ports) == 0 || slices.ContainsFunc(r.Ports, func(p rule.PortRange) bool { return p.Contains(53) }))
	})
	if captures {
		return nil
	}
	err := fmt.Sprintf("%s apply to the DNS queries the rules capture, and no rule captures those over UDP: add -rule 'udp->53' before the others", strings.Join(set, ", "))
	if example != "" {
		err += ", such as " + example
	}
	return errors.New(err)
}
