module github.com/wzshiming/netflow/handler/quic

go 1.27.3

require (
	github.com/quic-go/quic-go v0.66.0
	github.com/wzshiming/netflow v0.0.0-20261214070059-2d880526dc43
	github.com/wzshiming/sni v0.0.10
	github.com/wzshiming/sni/quicsni/quicgo v0.0.0-20261212181917-48c944976077
)

require (
	github.com/wzshiming/cmux v0.6.0 // indirect
	github.com/wzshiming/netflow/netset v0.0.0-20261214073550-19e61a677941 // indirect
	github.com/wzshiming/trie v0.4.0 // indirect
	golang.org/x/crypto v0.61.0 // indirect
	golang.org/x/net v0.65.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
)

// The handler is built and tested with the netflow of the same tree; those
// who require it get the netflow it requires, or a later one. That netflow
// must be one without handler/quic, which would hold the package too, and
// with the packages addrport, datagram and idle, which were internal before.
// The handler imports no internal package of netflow, which keeps no
// compatibility across versions.
replace (
	github.com/wzshiming/netflow => ../..
	github.com/wzshiming/netflow/defaultroute => ../../defaultroute
	github.com/wzshiming/netflow/netset => ../../netset
)
