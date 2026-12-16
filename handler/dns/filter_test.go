package dns

import (
	"context"
	"encoding/binary"
	"net/netip"
	"sync/atomic"
	"testing"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/wzshiming/netflow"
)

// testOfType has testAsk ask for records of typ.
func testOfType(typ dnsmessage.Type) func(m *dnsmessage.Message) {
	return func(m *dnsmessage.Message) { m.Questions[0].Type = typ }
}

// testWithEDNS has testAsk add an OPT record.
func testWithEDNS(m *dnsmessage.Message) { m.Additionals = append(m.Additionals, opt()) }

// testRRSIG is an RRSIG record of name covering records of covered, with no more of its RDATA than that.
func testRRSIG(name string, covered dnsmessage.Type) dnsmessage.Resource {
	return testRecord(name, 60, &dnsmessage.UnknownResource{Type: typeRRSIG, Data: binary.BigEndian.AppendUint16(nil, uint16(covered))})
}

// testHTTPS is an HTTPS record of name with an ipv4hint and an ipv6hint parameter.
func testHTTPS(name string) dnsmessage.Resource {
	return testRecord(name, 60, &dnsmessage.HTTPSResource{SVCBResource: dnsmessage.SVCBResource{
		Priority: 1,
		Target:   dnsmessage.MustNewName("."),
		Params: []dnsmessage.SVCParam{
			{Key: dnsmessage.SVCParamIPv4Hint, Value: []byte{192, 0, 2, 1}},
			{Key: dnsmessage.SVCParamIPv6Hint, Value: []byte{0x20, 0x01, 0x0d, 0xb8, 15: 1}},
		},
	}})
}

// testDualStack answers every question with its records of both families: an A and an AAAA record, with the RRSIG of each, an HTTPS record with hints of both, and an AAAA record of the server in the additional section.
func testDualStack(q dnsmessage.Message, reply *dnsmessage.Message) bool {
	name := q.Questions[0].Name.String()
	aaaa := testRecord(name, 60, &dnsmessage.AAAAResource{AAAA: [16]byte{0x20, 0x01, 0x0d, 0xb8, 15: 2}})
	switch q.Questions[0].Type {
	case dnsmessage.TypeA:
		reply.Answers = append(reply.Answers, testRecord(name, 60, &dnsmessage.AResource{A: [4]byte{192, 0, 2, 2}}), testRRSIG(name, dnsmessage.TypeA))
	case dnsmessage.TypeAAAA:
		reply.Answers = append(reply.Answers, aaaa, testRRSIG(name, dnsmessage.TypeAAAA))
	case dnsmessage.TypeHTTPS:
		reply.Answers = append(reply.Answers, testHTTPS(name))
	case dnsmessage.TypeALL:
		reply.Answers = append(reply.Answers,
			testRecord(name, 60, &dnsmessage.AResource{A: [4]byte{192, 0, 2, 2}}), testRRSIG(name, dnsmessage.TypeA),
			aaaa, testRRSIG(name, dnsmessage.TypeAAAA))
	}
	reply.Authorities = append(reply.Authorities, testNS(60))
	reply.Additionals = append(reply.Additionals, testGlue(60))
	return true
}

// testFiltering returns a Handler mirroring a dual-stack upstream that keeps IPv6 addresses back while filter is set, filtering on from the start.
func testFiltering() (h *Handler, up *fakeUpstream, filter *atomic.Bool) {
	up = &fakeUpstream{answer: testDualStack}
	filter = new(atomic.Bool)
	filter.Store(true)
	h = testMirror(up, 0)
	h.Middleware = []Middleware{FilterAAAA(func(context.Context, *Query) bool { return filter.Load() })}
	return h, up, filter
}

// testExpectNoIPv6 fails t unless m holds no AAAA record, no RRSIG covering one and no ipv6hint.
func testExpectNoIPv6(t *testing.T, m dnsmessage.Message) {
	t.Helper()
	testExpectNo(t, m, ipv6)
}

func TestFilterAAAAAnswersAAAAQueryWithNoRecordsWithoutAskingUpstream(t *testing.T) {
	h, up, _ := testFiltering()
	s := testServeUDP(t, h, testClient)
	m := s.ask(t, testAsk(t, "example.com.", testOfType(dnsmessage.TypeAAAA), testWithEDNS).query, testServer)
	if !m.Response || m.ID != 0x1234 || m.RCode != dnsmessage.RCodeSuccess || len(m.Questions) != 1 || m.Questions[0].Type != dnsmessage.TypeAAAA || len(m.Answers) != 0 || len(m.Authorities) != 0 {
		t.Fatalf("reply = %s, want NOERROR to the AAAA question with no records", testRender(m))
	}
	if len(m.Additionals) != 1 || m.Additionals[0].Header.Type != dnsmessage.TypeOPT {
		t.Errorf("additionals = %v, want the OPT record alone, as the query has one", m.Additionals)
	}
	if asked := up.queries(); len(asked) != 0 {
		t.Errorf("the upstream got %d queries, want none", len(asked))
	}
}

func TestFilterAAAATakesIPv6AddressesOutOfOtherReplies(t *testing.T) {
	h, _, _ := testFiltering()
	s := testServeTCP(t, h, testServer)

	m := s.ask(t, testAsk(t, "example.com.").query)
	testExpectNoIPv6(t, m)
	if len(m.Answers) != 2 || len(m.Authorities) != 1 || len(m.Additionals) != 0 {
		t.Errorf("reply = %s, want the A record and its RRSIG and the NS record, the AAAA glue alone taken out", testRender(m))
	}

	m = s.ask(t, testAsk(t, "example.com.", testOfType(dnsmessage.TypeALL)).query)
	testExpectNoIPv6(t, m)
	if len(m.Answers) != 2 {
		t.Errorf("answers of ANY = %v, want the A record and its RRSIG", m.Answers)
	}

	m = s.ask(t, testAsk(t, "example.com.", testOfType(dnsmessage.TypeHTTPS)).query)
	testExpectNoIPv6(t, m)
	if len(m.Answers) != 1 {
		t.Fatalf("answers of HTTPS = %v, want the HTTPS record", m.Answers)
	}
	https := m.Answers[0].Body.(*dnsmessage.HTTPSResource)
	if v4, ok := https.GetParam(dnsmessage.SVCParamIPv4Hint); !ok || netip.AddrFrom4([4]byte(v4)) != netip.MustParseAddr("192.0.2.1") {
		t.Errorf("HTTPS record = %#v, want its ipv4hint kept", https)
	}
}

func TestFilterAAAAChangesWithoutTheCacheKeepingAFilteredReply(t *testing.T) {
	h, up, filter := testFiltering()
	s := testServeUDP(t, h, testClient)
	if m := s.ask(t, testAsk(t, "example.com.").query, testServer); len(m.Additionals) != 0 {
		t.Fatalf("reply = %s, want the AAAA glue taken out", testRender(m))
	}
	filter.Store(false)
	if m := s.ask(t, testAsk(t, "example.com.").query, testServer); len(m.Additionals) != 1 {
		t.Errorf("reply = %s, want the AAAA glue the cache kept", testRender(m))
	}
	m := s.ask(t, testAsk(t, "example.com.", testOfType(dnsmessage.TypeAAAA)).query, testServer)
	if len(m.Answers) != 2 {
		t.Errorf("reply = %s, want the AAAA record and its RRSIG", testRender(m))
	}
	if asked := up.queries(); len(asked) != 2 {
		t.Errorf("the upstream got %d queries, want 2: one for A, which the cache then answers, and one for AAAA", len(asked))
	}
}

func TestFilterAAAAIsAskedWithClientOfFlow(t *testing.T) {
	up := &fakeUpstream{answer: testDualStack}
	h := testMirror(up, 0)
	ipv4Only := netip.MustParseAddrPort("10.0.0.3:40000")
	h.Middleware = []Middleware{FilterAAAA(func(ctx context.Context, _ *Query) bool {
		addr := netflow.ClientAddr(ctx)
		return addr != nil && addr.String() == ipv4Only.String()
	})}
	aaaa := testAsk(t, "example.com.", testOfType(dnsmessage.TypeAAAA)).query
	if m := testServeUDP(t, h, ipv4Only).ask(t, aaaa, testServer); len(m.Answers) != 0 {
		t.Errorf("reply to %v = %s, want no records", ipv4Only, testRender(m))
	}
	if m := testServeUDP(t, h, testClient).ask(t, aaaa, testServer); len(m.Answers) != 2 {
		t.Errorf("reply to %v = %s, want the AAAA record and its RRSIG", testClient, testRender(m))
	}
}

func TestWithoutLeavesReplyWithNoneAlone(t *testing.T) {
	reply := []byte(testReply)
	if got := without(reply, ipv6); &got[0] != &reply[0] {
		t.Errorf("without repacked a reply with no IPv6 address")
	}
	short := []byte("\x12\x34")
	if got := without(short, ipv6); string(got) != string(short) {
		t.Errorf("without(%q) = %q, want it alone", short, got)
	}
}

func TestWithoutAAndWithoutAAAATakeOneFamilyOutOfAReply(t *testing.T) {
	asked := testAsk(t, "example.com.", testOfType(dnsmessage.TypeHTTPS))
	var q dnsmessage.Message
	if err := q.Unpack(asked.query); err != nil {
		t.Fatal(err)
	}
	reply := dnsmessage.Message{Header: dnsmessage.Header{ID: q.ID, Response: true}, Questions: q.Questions}
	name := "example.com."
	reply.Answers = append(reply.Answers,
		testRecord(name, 60, &dnsmessage.AResource{A: [4]byte{192, 0, 2, 2}}), testRRSIG(name, dnsmessage.TypeA),
		testRecord(name, 60, &dnsmessage.AAAAResource{AAAA: [16]byte{0x20, 0x01, 0x0d, 0xb8, 15: 2}}), testRRSIG(name, dnsmessage.TypeAAAA),
		testHTTPS(name))
	packed, err := reply.Pack()
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name    string
		without func([]byte) []byte
		out     family
		kept    family
	}{
		{"WithoutA", WithoutA, ipv4, ipv6},
		{"WithoutAAAA", WithoutAAAA, ipv6, ipv4},
	} {
		var m dnsmessage.Message
		if err := m.Unpack(test.without(packed)); err != nil {
			t.Fatalf("%s: %v", test.name, err)
		}
		testExpectNo(t, m, test.out)
		if len(m.Answers) != 3 {
			t.Errorf("%s: answers = %s, want the %v record, its RRSIG and the HTTPS record", test.name, testRender(m), test.kept.typ)
		}
		if _, ok := m.Answers[2].Body.(*dnsmessage.HTTPSResource).GetParam(test.kept.hint); !ok {
			t.Errorf("%s: HTTPS record = %s, want its %v kept", test.name, testRender(m), test.kept.hint)
		}
	}
}

// testExpectNo fails t unless m holds no address of f: no record of its type, no RRSIG covering one and no hint of it.
func testExpectNo(t *testing.T, m dnsmessage.Message, f family) {
	t.Helper()
	for _, section := range [][]dnsmessage.Resource{m.Answers, m.Authorities, m.Additionals} {
		for _, r := range section {
			switch body := r.Body.(type) {
			case *dnsmessage.UnknownResource:
				if body.Type == typeRRSIG && dnsmessage.Type(binary.BigEndian.Uint16(body.Data)) == f.typ {
					t.Fatalf("reply = %s, want no RRSIG covering %v", testRender(m), f.typ)
				}
			case *dnsmessage.HTTPSResource:
				if _, ok := body.GetParam(f.hint); ok {
					t.Fatalf("reply = %s, want no %v", testRender(m), f.hint)
				}
			default:
				if r.Header.Type == f.typ {
					t.Fatalf("reply = %s, want no %v record", testRender(m), f.typ)
				}
			}
		}
	}
}

func TestFilterAAnswersAQueryWithNoRecordsWithoutAskingUpstream(t *testing.T) {
	up := &fakeUpstream{answer: testDualStack}
	h := testMirror(up, 0)
	h.Middleware = []Middleware{FilterA(nil)}
	s := testServeUDP(t, h, testClient)
	testExpectFailed(t, s.ask(t, testAsk(t, "example.com.").query, testServer), 0x1234, "example.com.", dnsmessage.RCodeSuccess)
	if asked := up.queries(); len(asked) != 0 {
		t.Errorf("the upstream got %d queries, want none", len(asked))
	}
}

func TestFilterATakesIPv4AddressesOutOfOtherRepliesAndKeepsIPv6(t *testing.T) {
	up := &fakeUpstream{answer: testDualStack}
	h := testMirror(up, 0)
	h.Middleware = []Middleware{FilterA(nil)}
	s := testServeTCP(t, h, testServer)

	m := s.ask(t, testAsk(t, "example.com.", testOfType(dnsmessage.TypeAAAA)).query)
	if len(m.Answers) != 2 || len(m.Additionals) != 1 {
		t.Errorf("reply = %s, want the AAAA record, its RRSIG and the AAAA glue untouched", testRender(m))
	}

	m = s.ask(t, testAsk(t, "example.com.", testOfType(dnsmessage.TypeALL)).query)
	testExpectNo(t, m, ipv4)
	if len(m.Answers) != 2 || m.Answers[0].Header.Type != dnsmessage.TypeAAAA {
		t.Errorf("answers of ANY = %v, want the AAAA record and its RRSIG", m.Answers)
	}

	m = s.ask(t, testAsk(t, "example.com.", testOfType(dnsmessage.TypeHTTPS)).query)
	testExpectNo(t, m, ipv4)
	if len(m.Answers) != 1 {
		t.Fatalf("answers of HTTPS = %v, want the HTTPS record", m.Answers)
	}
	if _, ok := m.Answers[0].Body.(*dnsmessage.HTTPSResource).GetParam(dnsmessage.SVCParamIPv6Hint); !ok {
		t.Errorf("HTTPS record = %#v, want its ipv6hint kept", m.Answers[0].Body)
	}
}

func TestFilterAAndFilterAAAATogetherLeaveNoAddress(t *testing.T) {
	up := &fakeUpstream{answer: testDualStack}
	h := testMirror(up, 0)
	h.Middleware = []Middleware{FilterA(nil), FilterAAAA(nil)}
	s := testServeUDP(t, h, testClient)
	m := s.ask(t, testAsk(t, "example.com.", testOfType(dnsmessage.TypeALL)).query, testServer)
	testExpectNo(t, m, ipv4)
	testExpectNo(t, m, ipv6)
	if len(m.Answers) != 0 {
		t.Errorf("answers of ANY = %v, want none", m.Answers)
	}
}
