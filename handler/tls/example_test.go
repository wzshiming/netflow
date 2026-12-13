package tls_test

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/handler/tcp"
	flowtls "github.com/wzshiming/netflow/handler/tls"
)

// A Handler answers the TLS handshakes of the flows of its patterns and has
// another handler serve them: here one of handler/tcp, which relays the DNS
// queries the clients send over TLS, to port 853, to port 53 of the targets
// they dialled, in the clear.
func Example() {
	cert, err := tls.LoadX509KeyPair("cert.pem", "key.pem")
	if err != nil {
		fmt.Println(err)
		return
	}

	var d net.Dialer
	relay := &tcp.Handler{DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		return d.DialContext(ctx, network, net.JoinHostPort(host, "53"))
	}}

	mux := netflow.NewServeMux()
	mux.Handle("tcp", ":853", &flowtls.Handler{
		Config:  &tls.Config{Certificates: []tls.Certificate{cert}},
		Handler: relay,
	})
}

// The conn of a flow the Handler of a Handler is served is the TLS connection,
// which tells the server name its client asked for.
func ExampleHandler_serverName() {
	cert, err := tls.LoadX509KeyPair("cert.pem", "key.pem")
	if err != nil {
		fmt.Println(err)
		return
	}

	greet := func(_ context.Context, f netflow.Flow) {
		conn, err := netflow.Accept(f)
		if err != nil {
			return
		}
		defer conn.Close()
		state := conn.(*tls.Conn).ConnectionState()
		fmt.Fprintf(conn, "hello, client of %s at %v\n", state.ServerName, f.Target())
	}

	mux := netflow.NewServeMux()
	mux.Handle("tcp", ":443", &flowtls.Handler{
		Config:  &tls.Config{Certificates: []tls.Certificate{cert}},
		Handler: netflow.HandlerFunc(greet),
	})
}
