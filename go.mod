module github.com/wzshiming/netflow

go 1.27.3

require (
	github.com/wzshiming/cmux v0.6.0
	github.com/wzshiming/netflow/defaultroute v0.0.0-20261214072410-e0712c84e015
	github.com/wzshiming/netflow/netset v0.0.0-20261214072410-e0712c84e015
	github.com/wzshiming/sni v0.0.10
	golang.org/x/net v0.65.0
	golang.org/x/sys v0.51.0
)

require github.com/wzshiming/trie v0.4.0 // indirect

// netset and defaultroute are modules of their own, built and tested with
// netflow from the same tree; those who require netflow get the versions it
// requires, or later ones, so raise them when netflow needs what they add.
replace (
	github.com/wzshiming/netflow/defaultroute => ./defaultroute
	github.com/wzshiming/netflow/netset => ./netset
)
