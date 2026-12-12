package quic_test

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/wzshiming/netflow"
	flowquic "github.com/wzshiming/netflow/handler/quic"
)

// A Handler serves the QUIC connections of the UDP sessions of its patterns
// with its ServeConn, here one that echoes what each stream carries, for every
// address the clients dial at port 7.
func Example() {
	cert, err := tls.LoadX509KeyPair("cert.pem", "key.pem")
	if err != nil {
		fmt.Println(err)
		return
	}

	echo := func(stream *quic.Stream) {
		// Close ends what the server sends on the stream, once it copied
		// what the client sent until it closed its side.
		defer stream.Close()
		io.Copy(stream, stream)
	}

	h := &flowquic.Handler{
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{cert},
			NextProtos:   []string{"echo"},
		},
		Config: &quic.Config{KeepAlivePeriod: 15 * time.Second},
		ServeConn: func(ctx context.Context, conn *quic.Conn) {
			// The connection is served until its client closes it or ctx
			// ends; what its streams have not sent once this returns is
			// lost.
			for {
				stream, err := conn.AcceptStream(ctx)
				if err != nil {
					return
				}
				go echo(stream)
			}
		},
	}

	mux := netflow.NewServeMux()
	mux.Handle("udp", ":7", h)
}
