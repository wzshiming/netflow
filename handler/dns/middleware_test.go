package dns

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// testTrace returns a Middleware that appends name to *trace as the query passes in, and name+" reply" as the reply passes out.
func testTrace(mu *sync.Mutex, trace *[]string, name string) Middleware {
	note := func(s string) {
		mu.Lock()
		*trace = append(*trace, s)
		mu.Unlock()
	}
	return func(next Resolver) Resolver {
		return ResolverFunc(func(ctx context.Context, q *Query) ([]byte, error) {
			note(name)
			reply, err := next.Resolve(ctx, q)
			note(name + " reply")
			return reply, err
		})
	}
}

func TestMiddlewareWrapsTheMirrorFirstOutermost(t *testing.T) {
	var mu sync.Mutex
	var trace []string
	up := &fakeUpstream{}
	h := testMirror(up, 0)
	h.Middleware = []Middleware{testTrace(&mu, &trace, "a"), testTrace(&mu, &trace, "b")}
	testExpectAnswered(t, testServeUDP(t, h, testClient).ask(t, testAsk(t, "example.com.").query, testServer), 0x1234, "example.com.", 1)
	mu.Lock()
	defer mu.Unlock()
	if want := []string{"a", "b", "b reply", "a reply"}; !slices.Equal(trace, want) {
		t.Errorf("trace = %v, want %v", trace, want)
	}
}

func TestMiddlewareGetsTheQueryAsSent(t *testing.T) {
	up := &fakeUpstream{}
	h := testMirror(up, 0)
	got := make(chan Query, 1)
	h.Middleware = []Middleware{func(next Resolver) Resolver {
		return ResolverFunc(func(ctx context.Context, q *Query) ([]byte, error) {
			got <- *q
			return next.Resolve(ctx, q)
		})
	}}
	asking := testAsk(t, "Example.com.")
	testServeUDP(t, h, testClient).ask(t, asking.query, testOther)
	q := <-got
	question, ok := q.Question()
	if string(q.Message) != string(asking.query) || q.Server != testOther.String() || !slices.Equal(q.Upstreams, []string{testOther.String()}) || !ok || question.Name.String() != "Example.com." {
		t.Errorf("query = %+v, question %v, want the query as sent, to and from %v", q, question, testOther)
	}
}

func TestMiddlewareAnswersQueryWithoutAskingUpstream(t *testing.T) {
	up := &fakeUpstream{}
	h := testMirror(up, 0)
	h.Middleware = []Middleware{func(next Resolver) Resolver {
		return ResolverFunc(func(ctx context.Context, q *Query) ([]byte, error) {
			if question, _ := q.Question(); question.Name.String() == "blocked.example." {
				return q.Reply(dnsmessage.RCodeNameError)
			}
			return next.Resolve(ctx, q)
		})
	}}
	s := testServeTCP(t, h, testServer)
	testExpectFailed(t, s.ask(t, testAsk(t, "blocked.example.").query), 0x1234, "blocked.example.", dnsmessage.RCodeNameError)
	testExpectAnswered(t, s.ask(t, testAsk(t, "example.com.").query), 0x1234, "example.com.", 1)
	if asked := up.queries(); len(asked) != 1 {
		t.Errorf("the upstream got %d queries, want 1: the blocked one answered by the Middleware", len(asked))
	}
}

func TestMiddlewareRoutesQueryToOtherUpstreamsCachedApart(t *testing.T) {
	up := &fakeUpstream{}
	h := testMirror(up, 0)
	h.Upstreams = []string{"default:53"}
	h.Middleware = []Middleware{func(next Resolver) Resolver {
		return ResolverFunc(func(ctx context.Context, q *Query) ([]byte, error) {
			if question, _ := q.Question(); strings.HasSuffix(question.Name.String(), ".corp.") {
				q.Upstreams = append(q.Upstreams[:0:0], "corp:53")
			}
			return next.Resolve(ctx, q)
		})
	}}
	s := testServeUDP(t, h, testClient)
	for range 2 {
		testExpectAnswered(t, s.ask(t, testAsk(t, "host.corp.").query, testServer), 0x1234, "host.corp.", 1)
		testExpectAnswered(t, s.ask(t, testAsk(t, "example.com.").query, testServer), 0x1234, "example.com.", 1)
	}
	if got := testAddresses(up.recorded()); !slices.Equal(got, []string{"corp:53", "default:53"}) {
		t.Errorf("dials = %v, want corp:53 and then default:53, once each", got)
	}
	if asked := up.queries(); len(asked) != 2 {
		t.Errorf("the upstream got %d queries, want 2: the cache answers the later ones", len(asked))
	}
	if !slices.Equal(h.Upstreams, []string{"default:53"}) {
		t.Errorf("Upstreams = %v, changed by a Middleware", h.Upstreams)
	}
}

func TestMiddlewareErrorAnswersSERVFAILAndNoReplyNone(t *testing.T) {
	up := &fakeUpstream{}
	h := testMirror(up, 0)
	h.Middleware = []Middleware{func(next Resolver) Resolver {
		return ResolverFunc(func(ctx context.Context, q *Query) ([]byte, error) {
			switch question, _ := q.Question(); question.Name.String() {
			case "fail.example.":
				return nil, errors.New("fail")
			case "drop.example.":
				return nil, nil
			}
			return next.Resolve(ctx, q)
		})
	}}
	s := testServeUDP(t, h, testClient)
	testExpectFailed(t, s.ask(t, testAsk(t, "fail.example.").query, testServer), 0x1234, "fail.example.", dnsmessage.RCodeServerFailure)
	s.session.Send(testAsk(t, "drop.example.").withID(1), testServer)
	// The reply that comes next answers the query after the dropped one.
	testExpectAnswered(t, s.ask(t, testAsk(t, "example.com.").withID(2), testServer), 2, "example.com.", 1)
}

func TestMiddlewareThatTakesUpstreamsAwayAnswersSERVFAIL(t *testing.T) {
	up := &fakeUpstream{}
	h := testMirror(up, 0)
	h.Middleware = []Middleware{func(next Resolver) Resolver {
		return ResolverFunc(func(ctx context.Context, q *Query) ([]byte, error) {
			q.Upstreams = nil
			return next.Resolve(ctx, q)
		})
	}}
	testExpectFailed(t, testServeUDP(t, h, testClient).ask(t, testAsk(t, "example.com.").query, testServer), 0x1234, "example.com.", dnsmessage.RCodeServerFailure)
}

func TestStaleReplyIsRefreshedThroughMiddleware(t *testing.T) {
	h, up, clock, _ := testVersions(0)
	// A Middleware that passes on a copy of the query and a ctx of its own, which it cancels once it has the reply.
	h.Middleware = []Middleware{func(next Resolver) Resolver {
		return ResolverFunc(func(ctx context.Context, q *Query) ([]byte, error) {
			ctx, cancel := context.WithCancel(ctx)
			defer cancel()
			c := *q
			return next.Resolve(ctx, &c)
		})
	}}
	s := testServeUDP(t, h, testClient)
	asking := testAsk(t, "example.com.")
	testExpectAnswered(t, s.ask(t, asking.query, testServer), 0x1234, "example.com.", 1)
	clock.pass(61 * time.Second)
	testExpectTTL(t, s.ask(t, asking.query, testServer), 0)
	testEventually(t, "the upstream asked for a new reply, which then answers", func() bool {
		_, ok := h.cache.get(testServer.String(), asking.key, asking.query)
		return ok
	})
	if asked := up.queries(); len(asked) != 2 {
		t.Errorf("the upstream got %d queries, want 2", len(asked))
	}
}

func TestQueryReplyAnswersWithRecords(t *testing.T) {
	asking := testAsk(t, "example.com.", testWithEDNS)
	q := &Query{Message: asking.query}
	packed, err := q.Reply(dnsmessage.RCodeSuccess, testRecord("example.com.", 60, &dnsmessage.AResource{A: [4]byte{192, 0, 2, 9}}))
	if err != nil {
		t.Fatal(err)
	}
	m := testParse(t, packed)
	testExpectAnswered(t, m, 0x1234, "example.com.", 1)
	if !m.RecursionDesired || !m.RecursionAvailable || len(m.Additionals) != 1 || m.Additionals[0].Header.Type != dnsmessage.TypeOPT {
		t.Errorf("reply = %s, want RD and RA and an OPT record", testRender(m))
	}
	if _, err := (&Query{Message: []byte("short")}).Reply(dnsmessage.RCodeSuccess); err == nil {
		t.Errorf("Reply to a message that is no query: no error")
	}
}
