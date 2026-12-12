package dns

import (
	"context"
	"encoding/binary"

	"golang.org/x/net/dns/dnsmessage"
)

// typeRRSIG is the type of an RRSIG record, which dnsmessage does not parse: its RDATA starts with the type it covers.
const typeRRSIG dnsmessage.Type = 46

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
// when is called once per query, whose ctx carries the client as
// [netflow.ClientAddr] returns it, and must be safe for concurrent use. As the
// cache keeps the replies whole, its answer may change at any time, as when
// the default route of IPv6 comes or goes.
func FilterAAAA(when func(ctx context.Context, q *Query) bool) Middleware {
	return func(next Resolver) Resolver {
		return ResolverFunc(func(ctx context.Context, q *Query) ([]byte, error) {
			if when != nil && !when(ctx, q) {
				return next.Resolve(ctx, q)
			}
			if question, ok := q.Question(); ok && question.Type == dnsmessage.TypeAAAA {
				return q.Reply(dnsmessage.RCodeSuccess)
			}
			reply, err := next.Resolve(ctx, q)
			if reply == nil || err != nil {
				return reply, err
			}
			return withoutIPv6(reply), nil
		})
	}
}

// withoutIPv6 returns reply with no IPv6 address in it: without its AAAA records and the RRSIG records that cover them, in every section, and without the ipv6hint parameter of its SVCB and HTTPS records.
// It returns reply itself when there is nothing to take out, or when it does not parse.
func withoutIPv6(reply []byte) []byte {
	var m dnsmessage.Message
	if err := m.Unpack(reply); err != nil {
		return reply
	}
	changed := false
	strip := func(records []dnsmessage.Resource) []dnsmessage.Resource {
		kept := records[:0]
		for _, r := range records {
			switch body := r.Body.(type) {
			case *dnsmessage.AAAAResource:
				changed = true
				continue
			case *dnsmessage.UnknownResource:
				if body.Type == typeRRSIG && len(body.Data) >= 2 && dnsmessage.Type(binary.BigEndian.Uint16(body.Data)) == dnsmessage.TypeAAAA {
					changed = true
					continue
				}
			case *dnsmessage.SVCBResource:
				changed = body.DeleteParam(dnsmessage.SVCParamIPv6Hint) || changed
			case *dnsmessage.HTTPSResource:
				changed = body.DeleteParam(dnsmessage.SVCParamIPv6Hint) || changed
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
