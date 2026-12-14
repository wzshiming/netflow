module github.com/wzshiming/netflow

go 1.27.3

require (
	github.com/wzshiming/cmux v0.6.0
	github.com/wzshiming/netflow/defaultroute v0.0.0-00010101000000-000000000000
	github.com/wzshiming/netflow/netset v0.0.0-00010101000000-000000000000
	github.com/wzshiming/sni v0.0.10
	golang.org/x/net v0.63.0
	golang.org/x/sys v0.51.0
)

require github.com/wzshiming/trie v0.4.0 // indirect

// netset and defaultroute are modules of their own, built and tested with
// netflow from the same tree.
replace (
	github.com/wzshiming/netflow/defaultroute => ./defaultroute
	github.com/wzshiming/netflow/netset => ./netset
)
