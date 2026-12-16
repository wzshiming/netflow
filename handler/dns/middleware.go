package dns

import (
	"context"
	"errors"
	"slices"
	"sync/atomic"

	"golang.org/x/net/dns/dnsmessage"
)

// A Query is a DNS query a [Handler] answers, as a [Resolver] gets it.
//
// A Resolver may change its fields before it passes it on: the Message, to ask
// another question, or the Upstreams, to ask other servers.
type Query struct {
	// Message is the DNS query in wire format: a standard query of one
	// question, as the client sent it. The reply goes to the client as the
	// Resolver returns it, so one that changes the question or the ID
	// changes them back in the reply.
	Message []byte

	// Server is the host:port of the DNS server the client addressed.
	Server string

	// Upstreams are the DNS servers the Handler asks, in turn, the next
	// when one fails, named as in Handler.Upstreams: a host:port asked over
	// TCP, or a URL of udp, tcp or tls; those of Handler.Upstreams, or else
	// Server. The cache keeps the replies of each list of them apart. A
	// Resolver that wants other servers replaces the slice rather than
	// changing its elements.
	Upstreams []string
}

// Question returns the question of q.Message, and false if q.Message is not
// a query of one question that parses.
func (q *Query) Question() (dnsmessage.Question, bool) {
	if _, _, ok := queryKey(q.Message); !ok {
		return dnsmessage.Question{}, false
	}
	// queryKey saw the header and the question parse.
	var p dnsmessage.Parser
	p.Start(q.Message)
	question, _ := p.Question()
	return question, true
}

// Reply returns a reply to q.Message with rcode and the records of answers in
// its answer section: it has the ID, the question and the RD and CD flags of
// the query, the RA flag, and an OPT record if the query has one.
func (q *Query) Reply(rcode dnsmessage.RCode, answers ...dnsmessage.Resource) ([]byte, error) {
	_, k, ok := queryKey(q.Message)
	if !ok {
		return nil, errQuery
	}
	return packReply(q.Message, rcode, k.edns, answers)
}

// errQuery is the error of a Query whose Message is not a query of one question that parses.
var errQuery = errors.New("dns: the message is not a query of one question")

// errNoUpstream is the error of a Query with no Upstreams, which only a Resolver that took them away leaves.
var errNoUpstream = errors.New("dns: the query has no upstream to ask")

// A Resolver answers DNS queries for a [Handler].
//
// Resolve returns the reply to q, in wire format, that goes to the client: a
// reply too long for UDP is still truncated for it. A Resolver that returns
// an error has the client answered with SERVFAIL, unless ctx ended, and one
// that returns neither a reply nor an error has it get none, as when a
// resolver drops a query.
//
// The ctx of Resolve carries the client of the flow, as
// [netflow.ClientAddr] returns it, and ends with the flow.
type Resolver interface {
	Resolve(ctx context.Context, q *Query) ([]byte, error)
}

// ResolverFunc is a function that is a [Resolver].
type ResolverFunc func(ctx context.Context, q *Query) ([]byte, error)

// Resolve calls f(ctx, q).
func (f ResolverFunc) Resolve(ctx context.Context, q *Query) ([]byte, error) {
	return f(ctx, q)
}

// A Middleware wraps the [Resolver] next, which asks the cache and then the
// upstream servers, or the next Middleware in turn, into one of its own: one
// that may answer a query itself, change it before it passes it on, or change
// the reply next gives.
type Middleware func(next Resolver) Resolver

// resolver returns the Resolver of h: the mirror of h wrapped in its Middleware, the first outermost.
func (h *Handler) resolver() Resolver {
	h.chained.Do(func() {
		var r Resolver = ResolverFunc(h.mirror)
		for _, m := range slices.Backward(h.Middleware) {
			r = m(r)
		}
		h.chain = r
	})
	return h.chain
}

// refreshKey is the key of the ctx value, a *refreshSlot, where the mirror leaves the refresh of a stale reply for answer to call.
type refreshKey struct{}

// refreshSlot holds the refresh of a stale reply: it asks upstream for the reply to take its place, within the ctx it is given, that of the flow, and not that of the Resolve that left it, which a Middleware may have cut short.
type refreshSlot = atomic.Pointer[func(ctx context.Context)]

// setRefresh leaves refresh in the slot ctx carries, if it carries one.
func setRefresh(ctx context.Context, refresh func(ctx context.Context)) {
	if slot, ok := ctx.Value(refreshKey{}).(*refreshSlot); ok {
		slot.Store(&refresh)
	}
}

// packReply returns the reply to request, a query, with rcode and answers, with an OPT record if edns tells request has one, and nil if it cannot be made.
func packReply(request []byte, rcode dnsmessage.RCode, edns bool, answers []dnsmessage.Resource) ([]byte, error) {
	var p dnsmessage.Parser
	asked, err := p.Start(request)
	if err != nil {
		return nil, err
	}
	m := dnsmessage.Message{Header: dnsmessage.Header{ID: asked.ID, Response: true, OpCode: asked.OpCode, RecursionDesired: asked.RecursionDesired, RecursionAvailable: true, CheckingDisabled: asked.CheckingDisabled, RCode: rcode}, Answers: answers}
	if questions, err := p.AllQuestions(); err == nil {
		m.Questions = questions
	}
	if edns {
		m.Additionals = []dnsmessage.Resource{opt()}
	}
	return m.Pack()
}
