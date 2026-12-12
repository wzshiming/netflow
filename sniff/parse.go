package sniff

import (
	"bytes"
	"net/netip"
	"strings"
)

const (
	recordTypeHandshake     = 22
	handshakeTypeClientHelo = 1
	extensionServerName     = 0
	serverNameTypeHostName  = 0
)

// parseTLS returns the server name of the ClientHello whose records b begins with, as parse does.
func parseTLS(b []byte) (string, bool) {
	// The handshake messages may be split across records: join the payloads of those read whole.
	var msg []byte
	for len(b) > 0 {
		if b[0] != recordTypeHandshake {
			return "", true
		}
		if len(b) < 5 {
			break
		}
		if b[1] != 3 {
			return "", true
		}
		length := int(b[3])<<8 | int(b[4])
		if length == 0 || length > 1<<14+256 {
			return "", true
		}
		if len(b) < 5+length {
			break
		}
		msg = append(msg, b[5:5+length]...)
		b = b[5+length:]
		if len(msg) >= 4 && len(msg) >= 4+int(msg[1])<<16|int(msg[2])<<8|int(msg[3]) {
			break
		}
	}
	if len(msg) >= 1 && msg[0] != handshakeTypeClientHelo {
		return "", true
	}
	if len(msg) < 4 {
		return "", false
	}
	length := int(msg[1])<<16 | int(msg[2])<<8 | int(msg[3])
	if length > maxSniff {
		return "", true
	}
	if len(msg) < 4+length {
		return "", false
	}
	return clientHelloServerName(msg[4 : 4+length]), true
}

// clientHelloServerName returns the host name of the server_name extension of the ClientHello body hello, or "" if it has none or is malformed.
func clientHelloServerName(hello []byte) string {
	r := reader(hello)
	// legacy_version and random.
	if !r.skip(2+32) || !r.skipVector(1) || !r.skipVector(2) || !r.skipVector(1) {
		return ""
	}
	extensions, ok := r.vector(2)
	if !ok {
		return ""
	}
	for len(extensions) > 0 {
		typ, ok1 := extensions.uint16()
		data, ok2 := extensions.vector(2)
		if !ok1 || !ok2 {
			return ""
		}
		if typ != extensionServerName {
			continue
		}
		names, ok := data.vector(2)
		if !ok {
			return ""
		}
		for len(names) > 0 {
			nameType, ok1 := names.uint8()
			name, ok2 := names.vector(2)
			if !ok1 || !ok2 {
				return ""
			}
			if nameType == serverNameTypeHostName {
				return domainName(string(name))
			}
		}
		return ""
	}
	return ""
}

// reader reads the fields of a TLS message off its front.
type reader []byte

func (r *reader) skip(n int) bool {
	if len(*r) < n {
		return false
	}
	*r = (*r)[n:]
	return true
}

func (r *reader) uint8() (uint8, bool) {
	if len(*r) < 1 {
		return 0, false
	}
	v := (*r)[0]
	*r = (*r)[1:]
	return v, true
}

func (r *reader) uint16() (uint16, bool) {
	if len(*r) < 2 {
		return 0, false
	}
	v := uint16((*r)[0])<<8 | uint16((*r)[1])
	*r = (*r)[2:]
	return v, true
}

// vector reads a vector whose length is a prefix of lengthBytes, 1 or 2, bytes.
func (r *reader) vector(lengthBytes int) (reader, bool) {
	var n int
	switch lengthBytes {
	case 1:
		v, ok := r.uint8()
		if !ok {
			return nil, false
		}
		n = int(v)
	default:
		v, ok := r.uint16()
		if !ok {
			return nil, false
		}
		n = int(v)
	}
	if len(*r) < n {
		return nil, false
	}
	v := (*r)[:n]
	*r = (*r)[n:]
	return v, true
}

func (r *reader) skipVector(lengthBytes int) bool {
	_, ok := r.vector(lengthBytes)
	return ok
}

// httpMethods are the methods of the requests whose Host parseHTTP finds, each followed by its space.
var httpMethods = []string{"GET ", "POST ", "HEAD ", "PUT ", "DELETE ", "OPTIONS ", "PATCH ", "CONNECT ", "TRACE "}

// maxHTTPHeader bounds the header of a request parseHTTP looks for the Host in.
const maxHTTPHeader = 8 << 10

// parseHTTP returns the host of the Host header of the HTTP/1 request b begins with, as parse does.
func parseHTTP(b []byte) (string, bool) {
	method := false
	for _, m := range httpMethods {
		n := min(len(b), len(m))
		if string(b[:n]) == m[:n] {
			if n < len(m) {
				return "", false
			}
			method = true
			break
		}
	}
	if !method {
		return "", true
	}
	// The request line, then the header lines, each to be read whole.
	end := bytes.IndexByte(b, '\n')
	if end < 0 {
		return "", len(b) >= maxHTTPHeader
	}
	b = b[end+1:]
	for {
		end := bytes.IndexByte(b, '\n')
		if end < 0 {
			return "", len(b) >= maxHTTPHeader
		}
		line := strings.TrimSuffix(string(b[:end]), "\r")
		b = b[end+1:]
		if line == "" {
			return "", true
		}
		name, value, ok := strings.Cut(line, ":")
		if ok && strings.EqualFold(name, "Host") {
			return hostDomain(strings.TrimSpace(value)), true
		}
	}
}

// hostDomain returns the domain name of the host[:port] of a Host header, "" if it is an IP address or no domain name.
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
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	if name == "" || len(name) > 253 {
		return ""
	}
	if _, err := netip.ParseAddr(name); err == nil {
		return ""
	}
	for label := range strings.SplitSeq(name, ".") {
		if label == "" || len(label) > 63 {
			return ""
		}
		for _, c := range []byte(label) {
			if !('a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '-' || c == '_') {
				return ""
			}
		}
	}
	return name
}
