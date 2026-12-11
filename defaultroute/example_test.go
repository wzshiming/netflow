package defaultroute_test

import (
	"context"
	"errors"
	"fmt"
	"log"

	"github.com/wzshiming/netflow/defaultroute"
)

func ExampleInterface() {
	for _, network := range []string{"ip4", "ip6"} {
		iface, err := defaultroute.Interface(network)
		switch {
		case errors.Is(err, defaultroute.ErrNoDefaultRoute):
			fmt.Println(network, "has no default route")
		case err != nil:
			log.Fatal(err)
		default:
			fmt.Println(network, "leaves through", iface.Name)
		}
	}
}

func ExampleWatch() {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	changes, err := defaultroute.Watch(ctx)
	if err != nil {
		log.Fatal(err)
	}
	for change := range changes {
		log.Print(change)
	}
}
