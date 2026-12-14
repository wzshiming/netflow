package flags_test

import (
	"flag"
	"io"
	"slices"
	"testing"
	"time"

	"github.com/wzshiming/netflow/cmd/flags"
	"github.com/wzshiming/netflow/relay"
)

func TestRelay(t *testing.T) {
	parse := func(icmp bool, args ...string) (relay.Config, error) {
		c := relay.Config{ICMP: icmp}
		fs := flag.NewFlagSet("test", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		flags.Relay(fs, &c)
		return c, fs.Parse(args)
	}
	c, err := parse(false)
	if err != nil || c.ReadyPort != 80 || !c.ResetOnChange || c.DNS != nil || c.DNSFilterA || c.DNSFilterAAAA || c.Sniff || c.SniffTimeout != 0 {
		t.Fatalf("defaults = %+v, %v; want ReadyPort 80, ResetOnChange, and no DNS, DNS filter or sniffing", c, err)
	}
	c, err = parse(true, "-dns=192.0.2.53:53", "-dns=[2001:db8::53]:5353", "-ready-port=0", "-reset-on-change=false", "-udp-idle=5s", "-icmp-idle=2s")
	if err != nil || !slices.Equal(c.DNS, []string{"192.0.2.53:53", "[2001:db8::53]:5353"}) || c.ReadyPort != 0 || c.ResetOnChange || c.UDPIdle != 5*time.Second || c.ICMPIdle != 2*time.Second {
		t.Fatalf("parsed %+v, %v", c, err)
	}
	c, err = parse(false, "-dns-filter-ipv6", "-dns-filter-ipv4", "-dns-filter-ipv4=false")
	if err != nil || c.DNSFilterA || !c.DNSFilterAAAA {
		t.Fatalf("parsed %+v, %v; want the IPv6 filter alone", c, err)
	}
	c, err = parse(false, "-sniff", "-sniff-timeout=1s")
	if err != nil || !c.Sniff || c.SniffTimeout != time.Second {
		t.Fatalf("parsed %+v, %v; want sniffing for 1s", c, err)
	}
	for _, value := range []string{"1.1.1.1", "1.1.1.1:", ":53", "1.1.1.1:domain", "1.1.1.1:70000", "1.1.1.1:0"} {
		if _, err := parse(false, "-dns="+value); err == nil {
			t.Errorf("-dns=%s accepted", value)
		}
	}
	for _, value := range []string{"-1", "65536", "x"} {
		if _, err := parse(false, "-ready-port="+value); err == nil {
			t.Errorf("-ready-port=%s accepted", value)
		}
	}
	if _, err := parse(false, "-dns-filter-ipv6=maybe"); err == nil {
		t.Error("-dns-filter-ipv6=maybe accepted")
	}
	if _, err := parse(false, "-icmp-idle=1s"); err == nil {
		t.Error("-icmp-idle defined without ICMP")
	}
}
