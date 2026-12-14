package sniff_test

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/flowtest"
	"github.com/wzshiming/netflow/sniff"
)

// A Handler serves the flows before the ServeMux does, finding the domain of
// each for a DomainMux, whose handlers read the connection from its first
// byte.
func ExampleHandler() {
	domains := netflow.NewDomainMux()
	domains.HandleFunc("*.example.com", func(ctx context.Context, f netflow.Flow) {
		conn, err := netflow.Accept(f)
		if err != nil {
			return
		}
		defer conn.Close()
		req, err := http.ReadRequest(bufio.NewReader(conn))
		if err != nil {
			return
		}
		fmt.Println(netflow.Domain(ctx), req.Method, req.URL.Path)
		io.WriteString(conn, "HTTP/1.0 204 No Content\r\n\r\n")
	})
	domains.Handle("", netflow.RejectHandler())

	mux := netflow.NewServeMux()
	mux.Handle("tcp", ":80", domains)
	h := &sniff.Handler{Handler: mux}

	// A flow as a capture would hand it over, its conn one end of a pipe.
	conn, client := net.Pipe()
	f := flowtest.NewFlow("tcp", netip.MustParseAddrPort("93.184.216.34:80"), netip.MustParseAddrPort("192.168.1.2:40000"), conn)
	go h.ServeFlow(context.Background(), f)

	go io.WriteString(client, "GET /index.html HTTP/1.1\r\nHost: www.example.com\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		fmt.Println(err)
		return
	}
	fmt.Println(resp.Status)

	// Output:
	// www.example.com GET /index.html
	// 204 No Content
}
