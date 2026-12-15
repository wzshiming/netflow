package datagram

import (
	"bytes"
	"testing"
)

func TestQueueCopiesADatagramIntoAPooledBufferIfItHoldsIt(t *testing.T) {
	for _, tc := range []struct {
		size   int
		pooled bool
	}{{0, true}, {1, true}, {QueuedSize, true}, {QueuedSize + 1, false}, {65507, false}} {
		read := bytes.Repeat([]byte{'q'}, tc.size)
		q := Queue(read)
		// The session reads its next datagram into the buffer the queued one was read into.
		clear(read)
		if want := bytes.Repeat([]byte{'q'}, tc.size); !bytes.Equal(q.Data, want) {
			t.Errorf("Queue of a datagram of %d bytes holds %d bytes that differ from it once the buffer it was read into is reused", tc.size, len(q.Data))
		}
		if pooled := q.buf != nil; pooled != tc.pooled {
			t.Errorf("Queue of a datagram of %d bytes: pooled buffer %v, want %v", tc.size, pooled, tc.pooled)
		}
		q.Release()
	}
}
