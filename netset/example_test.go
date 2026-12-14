package netset_test

import (
	"fmt"
	"net/netip"

	"github.com/wzshiming/netflow/netset"
)

func ExamplePrefixes_Difference() {
	set := netset.PrefixesOf(netip.MustParsePrefix("10.0.0.0/8"))
	carved := netset.PrefixesOf(
		netip.MustParsePrefix("10.0.0.0/9"),
		netip.MustParsePrefix("10.192.0.0/10"),
	)
	fmt.Println(set.Difference(carved))

	// Output:
	// 10.128.0.0/10
}

func ExamplePrefixesOf() {
	set := netset.PrefixesOf(
		netip.MustParsePrefix("10.0.0.0/9"),
		netip.MustParsePrefix("10.128.0.0/9"),
		netip.MustParsePrefix("10.1.0.0/16"),
		netip.MustParsePrefix("11.0.0.0/8"),
	)
	fmt.Println(set)

	// Output:
	// 10.0.0.0/7
}

func ExamplePrefixes_Union() {
	a := netset.PrefixesOf(netip.MustParsePrefix("192.168.0.0/24"))
	b := netset.PrefixesOf(netip.MustParsePrefix("192.168.1.0/24"))
	fmt.Println(a.Union(b))

	// Output:
	// 192.168.0.0/23
}

func ExamplePrefixes_Contains() {
	private := netset.PrefixesOf(
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"),
	)
	for _, s := range []string{"10.1.2.3", "8.8.8.8", "::ffff:192.168.0.1"} {
		addr := netip.MustParseAddr(s)
		// An IPv4-mapped address is IPv6 until it is unmapped.
		fmt.Println(addr, private.Contains(addr), private.Contains(addr.Unmap()))
	}

	// Output:
	// 10.1.2.3 true true
	// 8.8.8.8 false false
	// ::ffff:192.168.0.1 false true
}

func ExamplePorts() {
	web, err := netset.ParsePorts("80,443,8000..8999")
	if err != nil {
		panic(err)
	}
	fmt.Println(web.Contains(443), web.Contains(8080), web.Contains(22))
	fmt.Println(netset.AllPorts().Difference(web))
	fmt.Println(web.Intersection(netset.PortsOf(netset.PortRange{First: 0, Last: 1023})))

	// Output:
	// true true false
	// 0..79,81..442,444..7999,9000..65535
	// 80,443
}
