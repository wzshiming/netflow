package datagram

import (
	"bytes"
	"sync"
)

// QueuedSize is the most bytes of a datagram a [Queued] holds in a pooled
// buffer: more than a datagram of any usual MTU takes.
const QueuedSize = 2048

var queuedPool = sync.Pool{New: func() any { return new([QueuedSize]byte) }}

// Queued is a copy of a datagram, queued for a reader once the buffer it was
// read into is lent again.
type Queued struct {
	// Data is the datagram.
	Data []byte
	// buf is the pooled buffer that holds Data, nil for a datagram too long
	// for one.
	buf *[QueuedSize]byte
}

// Queue returns a copy of datagram, in a pooled buffer if it fits in one.
func Queue(datagram []byte) Queued {
	if len(datagram) > QueuedSize {
		return Queued{Data: bytes.Clone(datagram)}
	}
	buf := queuedPool.Get().(*[QueuedSize]byte)
	return Queued{Data: buf[:copy(buf[:], datagram)], buf: buf}
}

// Release gives the buffer of q back, once nothing reads its Data any more.
func (q Queued) Release() {
	if q.buf != nil {
		queuedPool.Put(q.buf)
	}
}
