package flags

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// List is a flag of a list, as flag.Var takes it, that is its Defaults until
// a flag sets it. Each flag adds its items after those of the flags before
// it: "default" adds the Defaults, and an empty value adds nothing, so that a
// list given only empty values is empty.
type List[T any] struct {
	// Defaults is the list until a flag sets it.
	Defaults []T
	// Parse parses one item.
	Parse func(string) (T, error)
	// Sep, unless empty, separates the items of one value, and of String;
	// with none each value is one item, and String separates them with a
	// space.
	Sep string

	list []T
	set  bool
}

// NewPrefixList returns a List of CIDR prefixes and IP addresses,
// comma-separated, an address a prefix of its own alone.
func NewPrefixList(defaults []netip.Prefix) *List[netip.Prefix] {
	return &List[netip.Prefix]{Defaults: slices.Clone(defaults), Parse: ParsePrefix, Sep: ","}
}

// String returns the items of [List.Values], with fmt.Sprint, separated by
// Sep.
func (l *List[T]) String() string {
	if l == nil {
		return ""
	}
	items := l.Values()
	s := make([]string, len(items))
	for i, v := range items {
		s[i] = fmt.Sprint(v)
	}
	sep := l.Sep
	if sep == "" {
		sep = " "
	}
	return strings.Join(s, sep)
}

// Set adds the items of v after those of the flags before it, replacing the
// Defaults.
func (l *List[T]) Set(v string) error {
	items := []string{v}
	if l.Sep != "" {
		items = strings.Split(v, l.Sep)
	}
	var add []T
	for _, item := range items {
		switch item = strings.TrimSpace(item); item {
		case "":
		case "default":
			add = append(add, l.Defaults...)
		default:
			parsed, err := l.Parse(item)
			if err != nil {
				return err
			}
			add = append(add, parsed)
		}
	}
	l.list = append(l.list, add...)
	l.set = true
	return nil
}

// IsSet reports whether a flag set the list.
func (l *List[T]) IsSet() bool { return l.set }

// Values returns the list the flags gave, else the Defaults.
func (l *List[T]) Values() []T {
	if !l.set {
		return slices.Clone(l.Defaults)
	}
	return slices.Clone(l.list)
}

// ParsePrefix parses s as a CIDR prefix, or as an IP address, the prefix of
// that address alone.
func ParsePrefix(s string) (netip.Prefix, error) {
	prefix, err := netip.ParsePrefix(s)
	if err != nil {
		addr, addrErr := netip.ParseAddr(s)
		if addrErr != nil {
			return netip.Prefix{}, err
		}
		prefix = netip.PrefixFrom(addr, addr.BitLen())
	}
	return prefix, nil
}
