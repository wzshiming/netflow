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

func TestFindTheServerName(t *testing.T) {
	hello := clientHello(t, "Example.COM")
	for name, r := range map[string]io.Reader{
		"whole":       bytes.NewReader(hello),
		"byte a read": iotest.OneByteReader(bytes.NewReader(hello)),
	} {
		if domain := find(r); domain != "example.com" {
			t.Errorf("%s: find = %q, want example.com", name, domain)
		}
	}
	for n := range len(hello) {
		// sni stops reading once it read the server name, before the end of the ClientHello.
		if domain := find(bytes.NewReader(hello[:n])); domain != "" && domain != "example.com" {
			t.Fatalf("find of %d of the %d bytes of a ClientHello = %q, want none or example.com", n, len(hello), domain)
		}
	}
}

func TestFindWithoutServerName(t *testing.T) {
	// An IP address is sent no server name.
	if domain := find(bytes.NewReader(clientHello(t, "10.0.0.1"))); domain != "" {
		t.Errorf("find = %q, want no domain", domain)
	}
}

func TestFindTheHTTPHost(t *testing.T) {
	for _, tt := range []struct{ request, want string }{
		{"GET / HTTP/1.1\r\nAccept: */*\r\nHost: Example.com:8080\r\n\r\n", "example.com"},
		{"OPTIONS * HTTP/1.1\r\nhost: example.org.\r\n\r\n", "example.org"},
		{"GET / HTTP/1.1\r\nHost: 10.0.0.1\r\n\r\n", ""},
		{"GET / HTTP/1.1\r\nHost: [::1]:80\r\n\r\n", ""},
		{"GET / HTTP/1.1\r\nHost: no_t a domain\r\n\r\n", ""},
		{"GET / HTTP/1.1\r\nAccept: */*\r\n\r\n", ""},
		{"GET / HTTP/1.1\r\nAccept: */*\r\n", ""},
	} {
		for _, r := range []io.Reader{strings.NewReader(tt.request), iotest.OneByteReader(strings.NewReader(tt.request))} {
			if domain := find(r); domain != tt.want {
				t.Errorf("find(%q) = %q, want %q", tt.request, domain, tt.want)
			}
		}
	}
}

// TestFindStopsAtOnceOnAnotherProtocol reads what tells no domain, then a reader that fails the test if read.
func TestFindStopsAtOnceOnAnotherProtocol(t *testing.T) {
	for _, b := range []string{"SSH-2.0-x\r\n", "\x00\x01", "GETX", "GE T", "OPTIONSX", "\x16\x02"} {
		r := io.MultiReader(strings.NewReader(b), readerFunc(func([]byte) (int, error) {
			t.Errorf("find(%q) read on", b)
			return 0, io.EOF
		}))
		if domain := find(r); domain != "" {
			t.Errorf("find(%q) = %q, want none", b, domain)
		}
	}
}

type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }

func FuzzFind(f *testing.F) {
	f.Add(clientHello(f, "example.com"))
	f.Add([]byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		domain := find(bytes.NewReader(b))
		if domain != "" && domainName(domain) != domain {
			t.Errorf("find(%q) = %q, not a domain name", b, domain)
		}
	})
}

// sniLast returns the ClientHello record hello with its server_name extension moved to the end of its extensions, as a client that shuffles them may send it.
func sniLast(t *testing.T, hello []byte) []byte {
	t.Helper()
	body := hello[9:]
	sid := 2 + 32
	off := sid + 1 + int(body[sid])
	off += 2 + (int(body[off])<<8 | int(body[off+1]))
	off += 1 + int(body[off])
	extStart := off + 2
	exts := body[extStart:]
	var sni, rest []byte
	for len(exts) > 0 {
		n := 4 + (int(exts[2])<<8 | int(exts[3]))
		if exts[0] == 0 && exts[1] == 0 {
			sni = append(sni, exts[:n]...)
		} else {
			rest = append(rest, exts[:n]...)
		}
		exts = exts[n:]
	}
	if sni == nil {
		t.Fatal("no server_name extension")
	}
	out := append(append(append([]byte{}, hello[:9+extStart]...), rest...), sni...)
	return out
}

func TestFindTheServerNameAfterTheOtherExtensions(t *testing.T) {
	hello := sniLast(t, clientHello(t, "example.com"))
	if domain := find(bytes.NewReader(hello)); domain != "example.com" {
		t.Errorf("find = %q, want example.com", domain)
	}
}
