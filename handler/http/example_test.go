package http_test

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/netip"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/flowtest"
	flowhttp "github.com/wzshiming/netflow/handler/http"
)

// A Handler serves the flows of its patterns with a handler of net/http, here
// for every address the clients dial at port 80.
func Example() {
	h := &flowhttp.Handler{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "hello, %s\n", r.URL.Path[1:])
	})}
	defer h.Close()

	mux := netflow.NewServeMux()
	mux.Handle("tcp", ":80", h)

	// A flow as a capture would hand it over, its conn one end of a pipe.
	conn, client := net.Pipe()
	f := flowtest.NewFlow("tcp", netip.MustParseAddrPort("93.184.216.34:80"), netip.MustParseAddrPort("192.168.1.2:40000"), conn)
	go mux.ServeFlow(context.Background(), f)

	fmt.Fprint(client, "GET /gopher HTTP/1.0\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		fmt.Println(err)
		return
	}
	body, _ := bufio.NewReader(resp.Body).ReadString('\n')
	fmt.Print(resp.Status, ": ", body)

	// Output:
	// 200 OK: hello, gopher
}

// A Handler with a TLSConfig serves the flows of its patterns as HTTPS with a
// handler of net/http, here for every address the clients dial at port 443.
// The UDP sessions to that port are rejected, so that a client trying HTTP/3
// falls back to TCP.
func Example_tls() {
	cert, err := tls.LoadX509KeyPair("cert.pem", "key.pem")
	if err != nil {
		fmt.Println(err)
		return
	}

	h := &flowhttp.Handler{
		Handler:   http.FileServer(http.Dir("/var/www")),
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}},
	}
	defer h.Close()

	mux := netflow.NewServeMux()
	mux.Handle("tcp", ":443", h)
	mux.Handle("udp", ":443", netflow.RejectHandler())
}
