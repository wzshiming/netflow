package tracker_test

import (
	"context"
	"log"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/defaultroute"
	"github.com/wzshiming/netflow/handler/tcp"
	"github.com/wzshiming/netflow/handler/udp"
	"github.com/wzshiming/netflow/tracker"
)

// A Tracker closes the conns made over a default route as that route moves to
// another interface, so that their clients connect again at once.
func Example() {
	var conns tracker.Tracker

	mux := netflow.NewServeMux()
	mux.Handle("tcp", "", &tcp.Handler{DialContext: conns.DialContext(nil)})
	mux.Handle("udp", "", &udp.Handler{ListenPacket: conns.ListenPacket(nil)})

	changes, err := defaultroute.Watch(context.Background())
	if err != nil {
		log.Fatal(err)
	}
	for change := range changes {
		n, _ := conns.CloseNetwork(change.Network)
		log.Printf("%v: closed %d conns", change, n)
	}
}
