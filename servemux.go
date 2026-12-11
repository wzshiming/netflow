package netflow

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
)

// ServeMux is a flow multiplexer. It dispatches each flow by its network and
// destination to the handler whose pattern matches it, and rejects a flow that
// no pattern matches. A UDP session goes by its first datagram's destination,
// its handler then serving its datagrams to every target.
//
// # Patterns
//
// A pattern is one of
//
//	""           any address and port
//	host         that host and any port
//	host:port    that host and port
//	:port        any address and that port
//
// where host is an IP address or a CIDR prefix, its host bits masked off, IPv6
// in brackets when a port follows. An IPv4-mapped IPv6 address, or prefix of
// /96 or longer, is taken as IPv4; a zone is rejected. Port 0 means any port;
// an "icmp" flow has no port, so its pattern names none.
//
// # Precedence
//
// The registered hosts form layers, longest prefix first, an address being a
// full-length prefix, and the any-address layer last. A flow goes to the first
// layer containing its destination address, of its family, with a handler for
// its port or for any port; one with neither passes the flow on to the next
// layer. The pattern "" so serves the flows of its network that no other
// pattern does.
//
// A ServeMux is a [Handler], so one can serve a layer of another; it then
// dispatches with its own patterns, never handing a flow back to the outer
// ServeMux.
//
// The zero value is a ServeMux with no patterns, ready to use. A ServeMux must
// not be copied after first use.
type ServeMux struct {
	mu       sync.RWMutex
	handlers map[muxRoute]Handler
	// layers holds the registered prefixes of each network and family; the any-address layer, the zero Prefix, is not in it.
	layers map[muxFamily]*muxLayers
}

// muxFamily is a network and one of its address families.
type muxFamily struct {
	network string
	ipv6    bool
}

// muxLayers holds the prefixes of one muxFamily by their lengths: of each length one prefix at most holds a destination, so that its layers are found with a lookup per length, however many prefixes are registered.
type muxLayers struct {
	// lengths holds the lengths of the prefixes, longest first.
	lengths  []int
	prefixes map[netip.Prefix]struct{}
}

type muxRoute struct {
	network string
	prefix  netip.Prefix
	port    uint16
}

// NewServeMux allocates and returns a new [ServeMux], which rejects every flow
// until a handler is registered.
func NewServeMux() *ServeMux {
	return &ServeMux{}
}

// HandleFunc registers the handler function for the flows of network whose
// destination matches pattern, as [ServeMux.Handle] does.
func (m *ServeMux) HandleFunc(network, pattern string, handler func(context.Context, Flow)) {
	if handler == nil {
		panic(fmt.Sprintf("netflow: ServeMux.HandleFunc of a nil handler for %s %q", network, pattern))
	}
	m.Handle(network, pattern, HandlerFunc(handler))
}

// Handle registers the handler for the flows of network, which is "tcp", "udp"
// or "icmp", whose destination matches pattern. It panics on another network,
// a nil handler, an invalid pattern, an "icmp" pattern with a port, or a
// pattern already registered for network.
func (m *ServeMux) Handle(network, pattern string, h Handler) {
	if network != "tcp" && network != "udp" && network != "icmp" {
		panic(fmt.Sprintf("netflow: ServeMux.Handle of network %q, want tcp, udp or icmp", network))
	}
	if h == nil {
		panic(fmt.Sprintf("netflow: ServeMux.Handle of a nil handler for %s %q", network, pattern))
	}
	prefix, port, err := parseMuxPattern(pattern)
	if err != nil {
		panic(fmt.Sprintf("netflow: ServeMux.Handle of %s pattern %q: %v", network, pattern, err))
	}
	if network == "icmp" && port != 0 {
		panic(fmt.Sprintf("netflow: ServeMux.Handle of icmp pattern %q: icmp has no port", pattern))
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	route := muxRoute{network, prefix, port}
	if _, ok := m.handlers[route]; ok {
		panic(fmt.Sprintf("netflow: ServeMux.Handle of %s pattern %q registered twice", network, pattern))
	}
	if m.handlers == nil {
		m.handlers = make(map[muxRoute]Handler)
		m.layers = make(map[muxFamily]*muxLayers)
	}
	m.handlers[route] = h
	if !prefix.IsValid() {
		return
	}
	family := muxFamily{network, prefix.Addr().Is6()}
	layers := m.layers[family]
	if layers == nil {
		layers = &muxLayers{prefixes: make(map[netip.Prefix]struct{})}
		m.layers[family] = layers
	}
	layers.prefixes[prefix] = struct{}{}
	if i, held := slices.BinarySearchFunc(layers.lengths, prefix.Bits(), func(length, bits int) int { return bits - length }); !held {
		layers.lengths = slices.Insert(layers.lengths, i, prefix.Bits())
	}
}

// parseMuxPattern returns pattern's masked prefix, the zero Prefix for any address, and its port, 0 for any port.
func parseMuxPattern(pattern string) (netip.Prefix, uint16, error) {
	if pattern == "" {
		return netip.Prefix{}, 0, nil
	}
	whole := pattern
	if strings.HasPrefix(whole, "[") && strings.HasSuffix(whole, "]") {
		whole = whole[1 : len(whole)-1]
	}
	prefix, hostErr := parseMuxHost(whole)
	if hostErr == nil {
		return prefix, 0, nil
	}
	host, portText, err := net.SplitHostPort(pattern)
	if err != nil {
		return netip.Prefix{}, 0, hostErr
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil {
		return netip.Prefix{}, 0, fmt.Errorf("port %q: want 0 to 65535", portText)
	}
	if host == "" {
		return netip.Prefix{}, uint16(port), nil
	}
	prefix, err = parseMuxHost(host)
	if err != nil {
		return netip.Prefix{}, 0, err
	}
	return prefix, uint16(port), nil
}

// parseMuxHost parses an IP address as its full-length prefix, or a CIDR prefix masked, an IPv4-mapped one as IPv4.
func parseMuxHost(host string) (netip.Prefix, error) {
	if strings.Contains(host, "/") {
		prefix, err := netip.ParsePrefix(host)
		if err != nil {
			return netip.Prefix{}, err
		}
		// Checked before masking, which clears the ::ffff marker of a prefix shorter than /96.
		if addr := prefix.Addr(); addr.Is4In6() {
			if prefix.Bits() < 96 {
				return netip.Prefix{}, fmt.Errorf("IPv4-mapped prefix %s shorter than /96", prefix)
			}
			prefix = netip.PrefixFrom(addr.Unmap(), prefix.Bits()-96)
		}
		return prefix.Masked(), nil
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Prefix{}, err
	}
	if addr.Zone() != "" {
		return netip.Prefix{}, fmt.Errorf("address %s has zone %q", addr, addr.Zone())
	}
	addr = addr.Unmap()
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}

// ServeFlow dispatches f to the handler whose pattern matches its network and
// target, and rejects it if none does.
func (m *ServeMux) ServeFlow(ctx context.Context, f Flow) {
	if h := m.handler(f.Network(), f.Target()); h != nil {
		h.ServeFlow(ctx, f)
		return
	}
	f.Reject()
}

func (m *ServeMux) handler(network string, target netip.AddrPort) Handler {
	addr, port := target.Addr().Unmap(), target.Port()
	m.mu.RLock()
	defer m.mu.RUnlock()
	// A prefix has no zone, so none holds an address that has one.
	if layers := m.layers[muxFamily{network, addr.Is6()}]; layers != nil && addr.Zone() == "" {
		for _, bits := range layers.lengths {
			prefix, _ := addr.Prefix(bits)
			if _, registered := layers.prefixes[prefix]; !registered {
				continue
			}
			if h := m.layerHandler(network, prefix, port); h != nil {
				return h
			}
		}
	}
	return m.layerHandler(network, netip.Prefix{}, port)
}

// layerHandler returns the handler of network's layer prefix for port, else for any port.
func (m *ServeMux) layerHandler(network string, prefix netip.Prefix, port uint16) Handler {
	if h, ok := m.handlers[muxRoute{network, prefix, port}]; ok {
		return h
	}
	return m.handlers[muxRoute{network, prefix, 0}]
}
