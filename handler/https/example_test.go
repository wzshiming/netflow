package https_test

import (
	"crypto/tls"
	"fmt"
	"net/http"

	"github.com/wzshiming/netflow"
	flowhttps "github.com/wzshiming/netflow/handler/https"
)

// A Handler serves the flows of its patterns as HTTPS with a handler of
// net/http, here for every address the clients dial at port 443. The UDP
// sessions to that port are rejected, so that a client trying HTTP/3 falls back
// to TCP.
func Example() {
	cert, err := tls.LoadX509KeyPair("cert.pem", "key.pem")
	if err != nil {
		fmt.Println(err)
		return
	}

	h := &flowhttps.Handler{
		Handler:   http.FileServer(http.Dir("/var/www")),
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}},
	}
	defer h.Close()

	mux := netflow.NewServeMux()
	mux.Handle("tcp", ":443", h)
	mux.Handle("udp", ":443", netflow.RejectHandler())
}
