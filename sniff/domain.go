package sniff

import (
	"net/netip"
	"strings"

	"github.com/wzshiming/netflow/internal/domainname"
)

// hostDomain returns the domain name of a host, with a port or without, "" if it is an IP address or no domain name.
func hostDomain(host string) string {
	if strings.HasPrefix(host, "[") {
		return ""
	}
	if i := strings.LastIndexByte(host, ':'); i >= 0 {
		host = host[:i]
	}
	return domainName(host)
}

// domainName returns name in lower case without a trailing dot, or "" if it is an IP address or holds what no domain name does.
func domainName(name string) string {
	name = domainname.Normalize(name)
	if name == "" || len(name) > 253 || domainname.Check(name) != nil {
		return ""
	}
	if _, err := netip.ParseAddr(name); err == nil {
		return ""
	}
	return name
}
