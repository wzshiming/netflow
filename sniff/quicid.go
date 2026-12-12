package sniff

import (
	"net"
	"net/netip"
	"sync"

	"github.com/wzshiming/sni/quicsni/quicid"
)

// quicIDs returns the table of the connection IDs of h.
func (h *Handler) quicIDs() *quicid.Table {
	if h.QUICIDs != nil {
		return h.QUICIDs
	}
	return &h.ownIDs
}

// learningConn is the conn of a sniffed session, which learns the connection IDs of the servers from the datagrams written to the client, and from those the client sends.
type learningConn struct {
	*replayPacketConn
	ids    *quicid.Table
	domain string
	// target is the target of the session, which Write sends from.
	target netip.AddrPort

	mu sync.Mutex
	// lastTarget and lastID are the target and the ID of the last datagram the client sent with a short header, which is not added again.
	lastTarget netip.AddrPort
	lastID     []byte
}

// written learns the ID of the datagram b written to the client from the target addr.
func (c *learningConn) written(b []byte, target netip.AddrPort) {
	if id, ok := quicid.ServerID(b); ok {
		c.ids.Add(target, id, c.domain)
	}
}

// read learns the ID of the datagram b the client sent to the target addr.
func (c *learningConn) read(b []byte, addr net.Addr) {
	udp, ok := addr.(*net.UDPAddr)
	if !ok || len(b) == 0 || b[0]&0xc0 != 0x40 {
		return
	}
	target := udp.AddrPort()
	id := c.ids.ClientID(target, b)
	if id == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if target == c.lastTarget && string(id) == string(c.lastID) {
		return
	}
	c.lastTarget, c.lastID = target, append(c.lastID[:0], id...)
	c.ids.Add(target, id, c.domain)
}

func (c *learningConn) ReadFrom(b []byte) (int, net.Addr, error) {
	n, addr, err := c.replayPacketConn.ReadFrom(b)
	if err == nil {
		c.read(b[:n], addr)
	}
	return n, addr, err
}

func (c *learningConn) Read(b []byte) (int, error) {
	n, _, err := c.ReadFrom(b)
	return n, err
}

func (c *learningConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	if udp, ok := addr.(*net.UDPAddr); ok && len(b) > 0 && b[0]&0x80 != 0 {
		c.written(b, udp.AddrPort())
	}
	return c.replayPacketConn.WriteTo(b, addr)
}

func (c *learningConn) Write(b []byte) (int, error) {
	if len(b) > 0 && b[0]&0x80 != 0 {
		c.written(b, c.target)
	}
	return c.replayPacketConn.Write(b)
}
