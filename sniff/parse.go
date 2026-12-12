package sniff

import (
	"bytes"
	"io"
	"net/netip"
	"strings"

	"github.com/wzshiming/sni"
)

// recordTypeHandshake is the first byte of a TLS record of a handshake, as a ClientHello is.
const recordTypeHandshake = 22

// httpMethods are the methods of the requests whose Host find looks for.
var httpMethods = []string{"GET", "POST", "HEAD", "PUT", "DELETE", "OPTIONS", "PATCH", "CONNECT", "TRACE"}

// maxMethod is the length of the longest of httpMethods.
const maxMethod = len("OPTIONS")

// find returns the domain the first bytes r reads tell the client asked for:
// the server name of a TLS ClientHello, with github.com/wzshiming/sni, or the
// Host of an HTTP/1 request, which is no IP address. It returns "" for
// another protocol, and once r fails before its bytes tell.
func find(r io.Reader) string {
	var first [1]byte
	if _, err := io.ReadFull(r, first[:]); err != nil {
		return ""
	}
	switch {
	case first[0] == recordTypeHandshake:
		// The major version of TLS, which sni checks only once it read the start of the ClientHello.
		var version [1]byte
		if _, err := io.ReadFull(r, version[:]); err != nil || version[0] != 3 {
			return ""
		}
		host, err := sni.TLSHost(io.MultiReader(bytes.NewReader([]byte{first[0], version[0]}), r))
		if err != nil {
			return ""
		}
		return domainName(host)
	case 'A' <= first[0] && first[0] <= 'Z':
		method, ok := readMethod(r, first[0])
		if !ok {
			return ""
		}
		host, err := sni.HTTPHost(io.MultiReader(strings.NewReader(method+" "), r))
		if err != nil {
			return ""
		}
		return hostDomain(host)
	}
	return ""
}

// readMethod reads the rest of the method of an HTTP request, whose first byte is first, and the space after it, and reports whether it is one of httpMethods.
func readMethod(r io.Reader, first byte) (string, bool) {
	method := []byte{first}
	var b [1]byte
	for {
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return "", false
		}
		if b[0] == ' ' {
			break
		}
		method = append(method, b[0])
		if len(method) > maxMethod || !hasMethodPrefix(string(method)) {
			return "", false
		}
	}
	for _, m := range httpMethods {
		if string(method) == m {
			return m, true
		}
	}
	return "", false
}

func hasMethodPrefix(prefix string) bool {
	for _, m := range httpMethods {
		if strings.HasPrefix(m, prefix) {
			return true
		}
	}
	return false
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
