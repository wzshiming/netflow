// Package datagram lends the buffers a session reads its datagrams into, each holding any datagram: a [Lender] takes one only once a datagram is there to read, and a session takes those of one that ended in place of allocating its own.
//
// It is a copy of the package of the same name internal to netflow: this module
// may import no internal package of netflow, which keeps no compatibility
// with the netflow this module requires.
package datagram

import "sync"

// Max is the most bytes of a UDP datagram or an ICMP message, which a buffer of Max bytes so holds whole.
const Max = 65535

var pool = sync.Pool{New: func() any { return new([Max]byte) }}

// Get returns a buffer, holding whatever was read into it last.
func Get() *[Max]byte { return pool.Get().(*[Max]byte) }

// Put gives b back for a later Get; nothing may read or write it any more.
func Put(b *[Max]byte) { pool.Put(b) }
