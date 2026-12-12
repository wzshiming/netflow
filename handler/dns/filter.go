package dns

import (
	"context"
	"encoding/binary"

	"golang.org/x/net/dns/dnsmessage"
)

// typeRRSIG is the type of an RRSIG record, which dnsmessage does not parse: its RDATA starts with the type it covers.
const typeRRSIG dnsmessage.Type = 46

// filtersAAAA reports whether the answers to the queries of ctx are to keep IPv6 addresses back, as FilterAAAA tells.
func (h *Handler) filtersAAAA(ctx context.Context) bool {
	return h.FilterAAAA != nil && h.FilterAAAA(ctx)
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
