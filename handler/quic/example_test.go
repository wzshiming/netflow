package quic_test

import (
	"context"
	"crypto/tls"
	"fmt"

	"golang.org/x/net/quic"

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
		// Close waits for the client to acknowledge what was written.
		defer stream.Close()
		buf := make([]byte, 4096)
		for {
			n, err := stream.Read(buf)
			if n > 0 {
				stream.Write(buf[:n])
				stream.Flush()
			}
			if err != nil {
				return
			}
		}
	}

	h := &flowquic.Handler{
		Config: &quic.Config{TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{cert},
			NextProtos:   []string{"echo"},
		}},
		ServeConn: func(ctx context.Context, conn *quic.Conn) {
			// The connection is served until its client closes it or ctx ends.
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
