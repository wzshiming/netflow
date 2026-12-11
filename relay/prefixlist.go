package relay

import (
	"net/netip"
	"slices"
	"strings"
)

// PrefixList is a [flag.Value] of a list of prefixes that is its defaults until a flag sets it.
// Each value is a comma-separated list of CIDR prefixes, of IP addresses, each for itself alone, or "default" for the defaults; an empty value adds nothing, so that a list given only empty values is empty.
type PrefixList struct {
	defaults []netip.Prefix
	list     []netip.Prefix
	set      bool
}

// NewPrefixList returns a list of defaults until a flag sets it.
func NewPrefixList(defaults []netip.Prefix) *PrefixList {
	return &PrefixList{defaults: slices.Clone(defaults)}
}

// String returns the list as a value of the flag would give it.
func (p *PrefixList) String() string {
	if p == nil {
		return ""
	}
	list := p.Get()
	s := make([]string, len(list))
	for i, v := range list {
		s[i] = v.String()
	}
	return strings.Join(s, ",")
}

// Set adds the prefixes of v to those of the flags before it, replacing the defaults.
func (p *PrefixList) Set(v string) error {
	var add []netip.Prefix
	for _, item := range strings.Split(v, ",") {
		switch item = strings.TrimSpace(item); item {
		case "":
		case "default":
			add = append(add, p.defaults...)
		default:
			prefix, err := netip.ParsePrefix(item)
			if err != nil {
				addr, addrErr := netip.ParseAddr(item)
				if addrErr != nil {
					return err
				}
				prefix = netip.PrefixFrom(addr, addr.BitLen())
			}
			add = append(add, prefix)
		}
	}
	p.list = append(p.list, add...)
	p.set = true
	return nil
}

// Get returns the list the flags gave, else the defaults.
func (p *PrefixList) Get() []netip.Prefix {
	if !p.set {
		return slices.Clone(p.defaults)
	}
	return slices.Clone(p.list)
}
