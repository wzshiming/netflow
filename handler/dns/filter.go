package dns

import (
	"context"
	"encoding/binary"

	"golang.org/x/net/dns/dnsmessage"
)

// typeRRSIG is the type of an RRSIG record, which dnsmessage does not parse: its RDATA starts with the type it covers.
const typeRRSIG dnsmessage.Type = 46

// FilterA returns a [Middleware] that keeps IPv4 addresses back from the
// clients of the queries for which when reports true, or of every query if
// when is nil, for a path that cannot reach them, such as an IPv6-only network
// out: the client then connects over IPv6 alone.
//
// It answers an A query at once with NOERROR and no records, without passing
// it on, and takes out of any other reply, as of an ANY query, the A records,
// with the RRSIG records covering them, and the ipv4hint parameter of its SVCB
// and HTTPS records. A DNSSEC-validating client finds such a reply bogus.
//
// when is called once per query, whose ctx carries the client as
// [netflow.ClientAddr] returns it, and must be safe for concurrent use. As the
// cache keeps the replies whole, its answer may change at any time, as when
// the default route of IPv4 comes or goes.
func FilterA(when func(ctx context.Context, q *Query) bool) Middleware {
	return filterFamily(when, ipv4)
}

// FilterAAAA returns a [Middleware] that keeps IPv6 addresses back from the
// clients of the queries for which when reports true, or of every query if
// when is nil, for a path that cannot reach them, such as through a proxy
// without IPv6: the client then connects over IPv4 alone.
//
// It answers an AAAA query at once with NOERROR and no records, without
// passing it on, and takes out of any other reply, as of an ANY query, the
// AAAA records, with the RRSIG records covering them, and the ipv6hint
// parameter of its SVCB and HTTPS records. A DNSSEC-validating client finds
// such a reply bogus.
//
// when is called as for [FilterA]. With both, a name has no address left.
func FilterAAAA(when func(ctx context.Context, q *Query) bool) Middleware {
	return filterFamily(when, ipv6)
}

// WithoutA returns reply, a DNS message, with no IPv4 address in it, as
// [FilterA] passes the replies on: without its A records and the RRSIG
// records covering them, in every section, and without the ipv4hint
// parameter of its SVCB and HTTPS records. It returns reply itself when there
// is nothing to take out, or when it does not parse.
//
// It is for a reply that does not come through a [Handler], as one a client
// gets over a path that [FilterA] does not stand on.
func WithoutA(reply []byte) []byte {
	return without(reply, ipv4)
}

// WithoutAAAA returns reply with no IPv6 address in it, as [WithoutA] does
// for IPv4: without its AAAA records, the RRSIG records covering them and the
// ipv6hint parameter of its SVCB and HTTPS records.
func WithoutAAAA(reply []byte) []byte {
	return without(reply, ipv6)
}

// family is what tells the addresses of one IP family in DNS: the type of their records and the SVCB parameter of their hints.
type family struct {
	typ  dnsmessage.Type
	hint dnsmessage.SVCParamKey
}

var (
	ipv4 = family{dnsmessage.TypeA, dnsmessage.SVCParamIPv4Hint}
	ipv6 = family{dnsmessage.TypeAAAA, dnsmessage.SVCParamIPv6Hint}
)

// filterFamily returns the Middleware that keeps the addresses of f back from the clients of the queries for which when reports true, or of every query if when is nil.
func filterFamily(when func(ctx context.Context, q *Query) bool, f family) Middleware {
	return func(next Resolver) Resolver {
		return ResolverFunc(func(ctx context.Context, q *Query) ([]byte, error) {
			if when != nil && !when(ctx, q) {
				return next.Resolve(ctx, q)
			}
			if question, ok := q.Question(); ok && question.Type == f.typ {
				return q.Reply(dnsmessage.RCodeSuccess)
			}
			reply, err := next.Resolve(ctx, q)
			if reply == nil || err != nil {
				return reply, err
			}
			return without(reply, f), nil
		})
	}
}

// without returns reply with no address of f in it: without its records of the type of f and the RRSIG records that cover them, in every section, and without the hint parameter of f of its SVCB and HTTPS records.
// It returns reply itself when there is nothing to take out, or when it does not parse.
func without(reply []byte, f family) []byte {
	var m dnsmessage.Message
	if err := m.Unpack(reply); err != nil {
		return reply
	}
	changed := false
	strip := func(records []dnsmessage.Resource) []dnsmessage.Resource {
		kept := records[:0]
		for _, r := range records {
			switch body := r.Body.(type) {
			case *dnsmessage.UnknownResource:
				if body.Type == typeRRSIG && len(body.Data) >= 2 && dnsmessage.Type(binary.BigEndian.Uint16(body.Data)) == f.typ {
					changed = true
					continue
				}
			case *dnsmessage.SVCBResource:
				changed = body.DeleteParam(f.hint) || changed
			case *dnsmessage.HTTPSResource:
				changed = body.DeleteParam(f.hint) || changed
			default:
				if r.Header.Type == f.typ {
					changed = true
					continue
				}
			}
			kept = append(kept, r)
		}
		return kept
	}
	m.Answers = strip(m.Answers)
	m.Authorities = strip(m.Authorities)
	m.Additionals = strip(m.Additionals)
	if !changed {
		return reply
	}
	packed, err := m.Pack()
	if err != nil {
		return reply
	}
	return packed
}
