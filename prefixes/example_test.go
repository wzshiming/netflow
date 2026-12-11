package prefixes_test

import (
	"fmt"
	"net/netip"

	"github.com/wzshiming/netflow/prefixes"
)

func ExampleDifference() {
	set := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	carved := []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/9"),
		netip.MustParsePrefix("10.192.0.0/10"),
	}
	fmt.Println(prefixes.Difference(set, carved))

	// Output:
	// [10.128.0.0/10]
}
