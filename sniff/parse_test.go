package sniff

import (
	"crypto/tls"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// clientHello returns the records of the ClientHello a crypto/tls client sends for serverName.
func clientHello(t testing.TB, serverName string) []byte {
	t.Helper()
	conn, peer := net.Pipe()
	defer peer.Close()
	go tls.Client(conn, &tls.Config{ServerName: serverName, InsecureSkipVerify: true}).Handshake()
	peer.SetDeadline(time.Now().Add(testWait))
	header := make([]byte, 5)
	if _, err := io.ReadFull(peer, header); err != nil {
		t.Fatal(err)
	}
	body := make([]byte, int(header[3])<<8|int(header[4]))
	if _, err := io.ReadFull(peer, body); err != nil {
		t.Fatal(err)
	}
	return append(header, body...)
}

// splitRecords splits the handshake of the one record b into records of at most size bytes each.
func splitRecords(b []byte, size int) []byte {
	header, msg := b[:5], b[5:]
	var out []byte
	for len(msg) > 0 {
		n := min(size, len(msg))
		out = append(out, header[0], header[1], header[2], byte(n>>8), byte(n))
		out = append(out, msg[:n]...)
		msg = msg[n:]
	}
	return out
}

func TestParseTLSWaitsForTheWholeClientHello(t *testing.T) {
	hello := clientHello(t, "Example.COM")
	for _, records := range [][]byte{hello, splitRecords(hello, 1), splitRecords(hello, 100)} {
		for n := 1; n < len(records); n++ {
			if domain, done := parse(records[:n]); done {
				t.Fatalf("parse of %d of the %d bytes of a ClientHello done with %q, want more read", n, len(records), domain)
			}
		}
		if domain, done := parse(records); !done || domain != "example.com" {
			t.Errorf("parse of a ClientHello = %q, %v; want example.com", domain, done)
		}
	}
}

func TestParseTLSWithoutServerName(t *testing.T) {
	// An IP address is sent no server name.
	if domain, done := parse(clientHello(t, "10.0.0.1")); !done || domain != "" {
		t.Errorf("parse = %q, %v; want no domain", domain, done)
	}
}

func TestParseGivesUpOnWhatTellsNoDomain(t *testing.T) {
	for _, b := range []string{
		"\x16\x02\x00\x00\x10",                 // not TLS 1.x
		"\x16\x03\x01\x00\x00",                 // empty record
		"\x16\x03\x01\x00\x04\x02\x00\x00\x00", // a ServerHello
		"SSH-2.0-x\r\n",
		"\x00\x01",
		"GETX",
		"GET / HTTP/1.1\r\nHost: no_t a domain\r\n\r\n",
	} {
		if domain, done := parse([]byte(b)); !done || domain != "" {
			t.Errorf("parse(%q) = %q, %v; want done with no domain", b, domain, done)
		}
	}
}

func TestParseHTTPWaitsForTheHost(t *testing.T) {
	request := "GET / HTTP/1.1\r\nAccept: */*\r\nHost: example.com\r\n\r\n"
	end := strings.Index(request, "example.com") + len("example.com\r\n")
	for n := 1; n < end; n++ {
		if domain, done := parse([]byte(request[:n])); done {
			t.Fatalf("parse(%q) done with %q, want more read", request[:n], domain)
		}
	}
	if domain, done := parse([]byte(request[:end])); !done || domain != "example.com" {
		t.Errorf("parse = %q, %v; want example.com", domain, done)
	}
	if _, done := parse([]byte("GET /" + strings.Repeat("a", maxHTTPHeader))); !done {
		t.Error("parse of a request line longer than maxHTTPHeader not done")
	}
}

func FuzzParse(f *testing.F) {
	f.Add(clientHello(f, "example.com"))
	f.Add([]byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) == 0 {
			return
		}
		domain, _ := parse(b)
		if domain != "" && domainName(domain) != domain {
			t.Errorf("parse(%q) = %q, not a domain name", b, domain)
		}
	})
}
