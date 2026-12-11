# netflow

Serves the flows a capture of a machine's traffic takes, flow by flow: what [tproxy](https://github.com/wzshiming/tproxy) and [tun](https://github.com/wzshiming/tun) hand your program.

## Packages

| | |
| --- | --- |
| `netflow` | the `Flow` a capture hands a `Handler`, the `Mux` that dispatches flows by network and destination, and the `Listener` that turns them into the conns of a `net.Listener` |
| `flowlog` | logs the flows a handler serves, and the dials and listens that fail for them |
| `handler/tcp` | relays a TCP flow to its target, passing half-closes on |
| `handler/udp` | relays the datagrams of a UDP session to their targets, full cone through one socket or through a conn per target |
| `handler/dns` | a mirror DNS server that asks its upstream over TCP and keeps the replies |
| `handler/icmp` | relays the echo requests of an ICMP session through an ICMP socket, or answers them itself |
| `defaultroute` | the interface that holds the default route of a family, and its changes as the system announces them |
| `tracker` | keeps the conns the handlers dial and listen for, to close those of a family when its default interface changes |
| `flowtest` | doubles of a flow and of the conn of a UDP session, for the tests of a handler |
| `prefixes` | sets of IP prefixes, one less another |

## License

Licensed under the MIT License. See [LICENSE](./LICENSE) for the full license text.
