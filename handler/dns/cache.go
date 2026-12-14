package dns

import (
	"bytes"
	"cmp"
	"encoding/binary"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/wzshiming/netflow/internal/evict"
)

// question is a DNS question as questions compare: its name in lower case.
type question struct {
	name  string
	typ   dnsmessage.Type
	class dnsmessage.Class
}

// asked returns q with the ASCII letters of its name, the only ones the DNS folds, in lower case.
func asked(q dnsmessage.Question) question {
	name := q.Name.Data[:q.Name.Length]
	for i, c := range name {
		if 'A' <= c && c <= 'Z' {
			name[i] = c + ('a' - 'A')
		}
	}
	return question{string(name), q.Type, q.Class}
}

// key is what tells the answers of one upstream apart: the question and, of its query, the RD and CD flags, whether it carries an OPT record and the DO bit of that record.
type key struct {
	question
	rd, cd, edns, do bool
}

// queryKey returns the ID and the key of datagram if it is a DNS query: a
// message that parses to its end, the headers of its additional records
// included, with QR=0, opcode QUERY and exactly one question.
func queryKey(datagram []byte) (uint16, key, bool) {
	var p dnsmessage.Parser
	h, err := p.Start(datagram)
	if err != nil || h.Response || h.OpCode != 0 {
		return 0, key{}, false
	}
	q, err := p.Question()
	if err != nil {
		return 0, key{}, false
	}
	if _, err := p.Question(); err != dnsmessage.ErrSectionDone {
		return 0, key{}, false
	}
	if p.SkipAllAnswers() != nil || p.SkipAllAuthorities() != nil {
		return 0, key{}, false
	}
	k := key{question: asked(q), rd: h.RecursionDesired, cd: h.CheckingDisabled}
	for {
		r, err := p.AdditionalHeader()
		if err == dnsmessage.ErrSectionDone {
			return h.ID, k, true
		}
		if err != nil || p.SkipAdditional() != nil {
			return 0, key{}, false
		}
		if r.Type == dnsmessage.TypeOPT {
			// RFC 6891 keeps the DO bit in the TTL field of the OPT record.
			k.edns, k.do = true, r.TTL&0x8000 != 0
		}
	}
}

// lifetime returns how long reply, which the upstream sent for the DNS query of id that asked q, may answer such queries from the cache; 0 means it is not stored.
func lifetime(reply []byte, id uint16, q question) time.Duration {
	if len(reply) > 4096 {
		return 0
	}
	var p dnsmessage.Parser
	h, err := p.Start(reply)
	if err != nil || !h.Response || h.OpCode != 0 || h.ID != id || h.Truncated {
		return 0
	}
	if got, err := p.Question(); err != nil || asked(got) != q {
		return 0
	}
	if _, err := p.Question(); err != dnsmessage.ErrSectionDone {
		return 0
	}
	// positive is the smallest TTL of the records but the OPT, at most 3600 s; negative the smaller of the TTL and the MINIMUM field of the SOA record in the authority section, at most 60 s, and 0 without one.
	positive, negative, answers := uint32(3600), uint32(0), 0
	for {
		r, err := p.AnswerHeader()
		if err == dnsmessage.ErrSectionDone {
			break
		}
		if err != nil || p.SkipAnswer() != nil {
			return 0
		}
		answers++
		positive = min(positive, r.TTL)
	}
	for {
		r, err := p.AuthorityHeader()
		if err == dnsmessage.ErrSectionDone {
			break
		}
		if err != nil {
			return 0
		}
		positive = min(positive, r.TTL)
		if r.Type == dnsmessage.TypeSOA {
			soa, err := p.SOAResource()
			if err != nil {
				return 0
			}
			negative = min(60, r.TTL, soa.MinTTL)
		} else if p.SkipAuthority() != nil {
			return 0
		}
	}
	for {
		r, err := p.AdditionalHeader()
		if err == dnsmessage.ErrSectionDone {
			break
		}
		if err != nil || p.SkipAdditional() != nil {
			return 0
		}
		if r.Type != dnsmessage.TypeOPT {
			positive = min(positive, r.TTL)
		} else if r.TTL>>24 != 0 {
			// The first byte of an OPT record's TTL field extends the RCODE, to one that is neither NOERROR nor NXDOMAIN.
			return 0
		}
	}
	switch {
	case h.RCode == dnsmessage.RCodeSuccess && answers > 0:
		return time.Duration(positive) * time.Second
	case h.RCode == dnsmessage.RCodeSuccess || h.RCode == dnsmessage.RCodeNameError:
		return time.Duration(negative) * time.Second
	}
	return 0
}

// cache keeps replies of the upstreams of one Handler, for all its sessions, to answer later DNS queries with; its zero value is ready to use.
type cache struct {
	// size is the most entries kept: 0 means 4096, a negative size none.
	size int
	// keep is how long past its lifetime an entry still answers as stale: 0 means 24h, a negative value not at all.
	keep time.Duration
	// now is the clock, time.Now if nil.
	now func() time.Time

	// mu guards entries.
	mu      sync.Mutex
	entries map[origin]entry
}

// origin tells the entries apart: the upstream a reply came from and the key of the query it answered.
type origin struct {
	upstream string
	key
}

// refreshRetry is how long a stale entry waits after one refresh was due before the next is.
const refreshRetry = 5 * time.Second

// entry is a reply its upstream sent, which answers queries from stored until expires and, as stale, for the keep of its cache after; retry is when its next refresh is due.
// reply is packed anew as answer writes it, but for the ID and the TTLs, which are at ttls: a query that spells its question as reply does gets a copy of it with those set.
type entry struct {
	reply                  []byte
	ttls                   []int
	stored, expires, retry time.Time
}

// limit returns the most entries c keeps, which is none unless it is positive.
func (c *cache) limit() int {
	return cmp.Or(c.size, 4096)
}

// clock returns the time c goes by as the wall clock shows it: the monotonic reading, dropped here, stands still while the machine sleeps.
func (c *cache) clock() time.Time {
	if c.now == nil {
		return time.Now().Round(0)
	}
	return c.now().Round(0)
}

// put keeps reply, which upstream sent to a DNS query of key k, to answer such queries for life; in a full cache it takes the place of an entry among those that expire first, and a reply that get could not write anew, for it does not unpack or may hold compressed names in data that is copied unread, is not kept.
func (c *cache) put(upstream string, k key, reply []byte, life time.Duration) {
	limit := c.limit()
	var m dnsmessage.Message
	if limit <= 0 || life <= 0 || m.Unpack(reply) != nil {
		return
	}
	for _, section := range [][]dnsmessage.Resource{m.Answers, m.Authorities, m.Additionals} {
		for _, r := range section {
			switch r.Header.Type {
			// MD, MF, MB, MG, MR, MINFO, RP, AFSDB, RT, SIG, PX, NXT and NAPTR: RFC 3597 section 4 lets their data hold compressed names, and dnsmessage parses none of them.
			case 3, 4, 7, 8, 9, 14, 17, 18, 21, 24, 26, 30, 35:
				return
			}
		}
	}
	packed, ttls, ok := template(&m, k)
	if !ok {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	at := origin{upstream, k}
	if _, held := c.entries[at]; !held && len(c.entries) >= limit {
		// The entry that expires first of a sample, an expired one whenever the sample holds any.
		evict.Least(c.entries, func(a, b entry) bool { return a.expires.Before(b.expires) })
	}
	if c.entries == nil {
		c.entries = make(map[origin]entry)
	}
	now := c.clock()
	c.entries[at] = entry{reply: packed, ttls: ttls, stored: now, expires: now.Add(life)}
}

// held returns the entry at and the time, unless c keeps none there or the clock was set back to before c kept it, which drops it; the caller holds c.mu.
func (c *cache) held(at origin) (entry, time.Time, bool) {
	e, ok := c.entries[at]
	now := c.clock()
	if ok && now.Before(e.stored) {
		// The clock was set back, and from then on nothing tells how long e has been kept.
		delete(c.entries, at)
		ok = false
	}
	return e, now, ok
}

// get answers query, a DNS query of key k to upstream, with the reply kept for such queries, unless c keeps none, its lifetime has passed or the clock was set back to before c kept it, which drops it: the reply gets the ID and the question of query, loses from each TTL the whole seconds it was kept, and has an OPT record, without options, only if query has one too.
func (c *cache) get(upstream string, k key, query []byte) ([]byte, bool) {
	c.mu.Lock()
	e, now, ok := c.held(origin{upstream, k})
	c.mu.Unlock()
	if !ok || !now.Before(e.expires) {
		return nil, false
	}
	return e.answer(query, now)
}

// stale answers query as get does, with TTLs of 0, from a reply whose lifetime has passed for no longer than c keeps it; due tells the caller to ask upstream for a new one, which it does of one entry once in refreshRetry.
func (c *cache) stale(upstream string, k key, query []byte) (reply []byte, due, ok bool) {
	keep := cmp.Or(c.keep, 24*time.Hour)
	at := origin{upstream, k}
	c.mu.Lock()
	e, now, ok := c.held(at)
	if ok = ok && now.Before(e.expires.Add(keep)); ok {
		if due = !now.Before(e.retry); due {
			e.retry = now.Add(refreshRetry)
			c.entries[at] = e
		}
	}
	c.mu.Unlock()
	if !ok {
		return nil, false, false
	}
	reply, ok = e.answer(query, now)
	return reply, due && ok, ok
}

// template returns m, unpacked from a reply to a query of key k, packed as answer writes it for such a query, with the offsets of the TTLs of its records but the OPT.
func template(m *dnsmessage.Message, k key) (packed []byte, ttls []int, ok bool) {
	for _, section := range []*[]dnsmessage.Resource{&m.Answers, &m.Authorities, &m.Additionals} {
		records := (*section)[:0]
		for _, r := range *section {
			if r.Header.Type == dnsmessage.TypeOPT {
				if !k.edns {
					continue
				}
				// The TTL field of an OPT record holds flags, and its options are what the upstream told another query.
				r.Body = &dnsmessage.OPTResource{}
			}
			records = append(records, r)
		}
		*section = records
	}
	packed, err := m.Pack()
	if err != nil {
		return nil, nil, false
	}
	ttls, ok = ttlOffsets(packed)
	return packed, ttls, ok
}

// ttlOffsets returns the offsets of the TTLs of the records of msg, a DNS message of one question, but those of the OPT records.
func ttlOffsets(msg []byte) ([]int, bool) {
	if len(msg) < 12 || binary.BigEndian.Uint16(msg[4:]) != 1 {
		return nil, false
	}
	records := int(binary.BigEndian.Uint16(msg[6:])) + int(binary.BigEndian.Uint16(msg[8:])) + int(binary.BigEndian.Uint16(msg[10:]))
	off, ok := skipName(msg, 12)
	if !ok || off+4 > len(msg) {
		return nil, false
	}
	off += 4
	ttls := make([]int, 0, records)
	for range records {
		if off, ok = skipName(msg, off); !ok || off+10 > len(msg) {
			return nil, false
		}
		if dnsmessage.Type(binary.BigEndian.Uint16(msg[off:])) != dnsmessage.TypeOPT {
			ttls = append(ttls, off+4)
		}
		off += 10 + int(binary.BigEndian.Uint16(msg[off+8:]))
	}
	return ttls, off == len(msg)
}

// skipName returns the offset past the name at off in msg.
func skipName(msg []byte, off int) (int, bool) {
	for off < len(msg) {
		switch n := int(msg[off]); {
		case n == 0:
			return off + 1, true
		case n&0xc0 == 0xc0:
			return off + 2, off+2 <= len(msg)
		case n&0xc0 != 0:
			return 0, false
		default:
			off += 1 + n
		}
	}
	return 0, false
}

// answer returns the reply of e for query, of key k, at now: a copy of e.reply with the ID of query and its TTLs less the whole seconds e was kept, if query spells its question as e.reply does, else e.reply unpacked and packed anew with the question of query, whose spelling the names e.reply compresses against its question would not keep.
func (e entry) answer(query []byte, now time.Time) ([]byte, bool) {
	age := uint32(now.Sub(e.stored) / time.Second)
	if end, ok := skipName(query, 12); ok && end+4 <= len(query) && end+4 <= len(e.reply) && bytes.Equal(query[12:end+4], e.reply[12:end+4]) {
		reply := bytes.Clone(e.reply)
		copy(reply, query[:2])
		for _, off := range e.ttls {
			ttl := binary.BigEndian.Uint32(reply[off:])
			binary.BigEndian.PutUint32(reply[off:], ttl-min(ttl, age))
		}
		return reply, true
	}
	var m dnsmessage.Message
	var p dnsmessage.Parser
	// put saw e.reply unpack, and queryKey the header and the question of query parse.
	m.Unpack(e.reply)
	h, _ := p.Start(query)
	q, _ := p.Question()
	m.ID, m.Questions = h.ID, []dnsmessage.Question{q}
	for _, section := range [][]dnsmessage.Resource{m.Answers, m.Authorities, m.Additionals} {
		for i, r := range section {
			if r.Header.Type != dnsmessage.TypeOPT {
				section[i].Header.TTL -= min(r.Header.TTL, age)
			}
		}
	}
	reply, err := m.Pack()
	return reply, err == nil
}
