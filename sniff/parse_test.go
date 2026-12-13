package sniff

import (
	"bytes"
	"crypto/tls"
	"io"
	"net"
	"strings"
	"testing"
	"testing/iotest"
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

// readerConn is a conn that reads r and does nothing else.
type readerConn struct {
	net.Conn
	r io.Reader
}

func (c readerConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// testSniffTCP returns the domain sniffTCP finds in what r reads, and fails t unless the conn it returns reads all of it.
func testSniffTCP(t *testing.T, b []byte, r io.Reader) string {
	t.Helper()
	_, domain, conn := sniffTCP(readerConn{r: r})
	if replayed, err := io.ReadAll(conn); err != nil || !bytes.Equal(replayed, b) {
		t.Errorf("the conn read back %d of the %d bytes, %v", len(replayed), len(b), err)
	}
	return domain
}

func TestSniffTCPFindsTheServerName(t *testing.T) {
	hello := clientHello(t, "Example.COM.")
	for name, b := range map[string][]byte{
		"one record":        hello,
		"records of 1 byte": splitRecords(hello, 1),
		"records of 100":    splitRecords(hello, 100),
		"followed by more":  append(append([]byte{}, hello...), "after"...),
	} {
		for how, r := range map[string]io.Reader{
			"whole":       bytes.NewReader(b),
			"byte a read": iotest.OneByteReader(bytes.NewReader(b)),
		} {
			if domain := testSniffTCP(t, b, r); domain != "example.com" {
				t.Errorf("%s, %s: domain %q, want example.com", name, how, domain)
			}
		}
	}
}

func TestSniffTCPOfACutClientHello(t *testing.T) {
	hello := clientHello(t, "example.com")
	for _, n := range []int{1, 4, 5, 50, len(hello) - 1} {
		if domain := testSniffTCP(t, hello[:n], bytes.NewReader(hello[:n])); domain != "" && domain != "example.com" {
			t.Errorf("domain of %d of the %d bytes of a ClientHello = %q", n, len(hello), domain)
		}
	}
}

func TestSniffTCPWithoutServerName(t *testing.T) {
	// An IP address is sent no server name.
	hello := clientHello(t, "10.0.0.1")
	if domain := testSniffTCP(t, hello, bytes.NewReader(hello)); domain != "" {
		t.Errorf("domain %q, want none", domain)
	}
}

func TestSniffTCPFindsTheHTTPHost(t *testing.T) {
	for _, tt := range []struct{ request, want string }{
		{"GET / HTTP/1.1\r\nAccept: */*\r\nHost: Example.com:8080\r\n\r\n", "example.com"},
		{"OPTIONS * HTTP/1.1\r\nhost: example.org.\r\n\r\n", "example.org"},
		{"GET http://proxied.example/x HTTP/1.1\r\nHost: other.example\r\n\r\n", "proxied.example"},
		{"GET / HTTP/1.1\r\nHost: 10.0.0.1:80\r\n\r\n", ""},
		{"GET / HTTP/1.1\r\nHost: [::1]\r\n\r\n", ""},
		{"GET / HTTP/1.1\r\nAccept: */*\r\n\r\n", ""},
		{"GET / HTTP/1.1\r\nHost: a b\r\n\r\n", ""},
		{"SSH-2.0-x\r\n", ""},
		{"\x00\x01\x02", ""},
	} {
		b := []byte(tt.request)
		if domain := testSniffTCP(t, b, iotest.OneByteReader(bytes.NewReader(b))); domain != tt.want {
			t.Errorf("domain of %q = %q, want %q", tt.request, domain, tt.want)
		}
	}
}

func TestDomainName(t *testing.T) {
	for _, tt := range []struct{ host, want string }{
		{"Example.COM", "example.com"},
		{"example.com.", "example.com"},
		{"_dmarc.example.com", "_dmarc.example.com"},
		{"10.0.0.1", ""},
		{"::1", ""},
		{"", ""},
		{".", ""},
		{"a..b", ""},
		{"ex ample.com", ""},
		{strings.Repeat("a", 64) + ".com", ""},
	} {
		if got := domainName(tt.host); got != tt.want {
			t.Errorf("domainName(%q) = %q, want %q", tt.host, got, tt.want)
		}
	}
}

func FuzzSniffTCP(f *testing.F) {
	f.Add(clientHello(f, "example.com"))
	f.Add([]byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		domain := testSniffTCP(t, b, bytes.NewReader(b))
		if domain != "" && domainName(domain) != domain {
			t.Errorf("domain %q of %q is not a domain name", domain, b)
		}
	})
}
