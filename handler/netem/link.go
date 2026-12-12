package netem

import (
	"container/heap"
	"errors"
	"net"
	"os"
	"sync"
	"time"
)

// errShut is the error of a write to a direction shut by CloseWrite.
var errShut = errors.New("netem: write after CloseWrite")

// A link is one direction of the link of a flow: what is sent on it is held
// until it is due, and then read in the order it falls due.
type link struct {
	profile Profile
	// stream links deliver bytes in order, without loss, pacing their writers; the others deliver datagrams whole, each on its own.
	stream bool
	random *random

	mu sync.Mutex
	// items are held by when they are due, the earliest first.
	items items
	// queued is how many bytes items hold.
	queued int
	// free is when what was sent last has left, and the link is free to send.
	free time.Time
	// last is when the item of a stream sent last is due: none sent after it is due earlier.
	last time.Time
	seq  uint64
	// writeErr fails the sends once the link is shut or closed.
	writeErr error
	// end is what a read returns once the items are read, set when the link is shut.
	end error
	// closed is set when the link is closed: its items are dropped and done closed.
	closed bool
	// changed is closed, and replaced, whenever an item is sent or read, or the link shut or closed.
	changed chan struct{}
	done    chan struct{}
}

func newLink(p Profile, stream bool, r *random) *link {
	return &link{profile: p, stream: stream, random: r, changed: make(chan struct{}), done: make(chan struct{})}
}

// notify wakes those waiting for a change; l.mu is held.
func (l *link) notify() {
	close(l.changed)
	l.changed = make(chan struct{})
}

// depart returns when n bytes sent at now leave, once those sent before them have; l.mu is held.
func (l *link) depart(now time.Time, n int) time.Time {
	start := now
	if l.free.After(start) {
		start = l.free
	}
	l.free = start.Add(l.profile.transmit(n))
	return l.free
}

// push holds a copy of data, from or to addr, until due; l.mu is held.
func (l *link) push(data []byte, addr net.Addr, due time.Time) {
	l.seq++
	heap.Push(&l.items, &item{data: append([]byte(nil), data...), addr: addr, due: due, seq: l.seq})
	l.queued += len(data)
	l.notify()
}

// write sends b on a stream link: each segment once there is room for it, leaving once the link is free, and returns once the last has left. It fails once dl is closed, counting the segments sent.
func (l *link) write(b []byte, dl <-chan struct{}) (int, error) {
	n := 0
	for len(b) > 0 {
		size := l.profile.segment()
		if size <= 0 || size > len(b) {
			size = len(b)
		}
		depart, err := l.enqueue(b[:size], dl)
		if err != nil {
			return n, err
		}
		n += size
		b = b[size:]
		if err := l.until(depart, dl); err != nil {
			return n, err
		}
	}
	return n, nil
}

// enqueue sends seg on a stream link once it has room for it, due no earlier than the segment before it, and returns when it leaves.
func (l *link) enqueue(seg []byte, dl <-chan struct{}) (time.Time, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for {
		if passed(dl) {
			return time.Time{}, os.ErrDeadlineExceeded
		}
		if l.writeErr != nil {
			return time.Time{}, l.writeErr
		}
		if l.queued == 0 || l.queued+len(seg) <= l.profile.buffer() {
			break
		}
		changed := l.changed
		l.mu.Unlock()
		select {
		case <-changed:
		case <-dl:
		}
		l.mu.Lock()
	}
	depart := l.depart(time.Now(), len(seg))
	due := depart.Add(l.profile.delay(l.random))
	if due.Before(l.last) {
		due = l.last
	}
	l.last = due
	l.push(seg, nil, due)
	return depart, nil
}

// until waits for t, and fails once dl is closed or the link closed.
func (l *link) until(t time.Time, dl <-chan struct{}) error {
	d := time.Until(t)
	if d <= 0 {
		return nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-dl:
		return os.ErrDeadlineExceeded
	case <-l.done:
		return net.ErrClosed
	}
}

// send sends the datagram b, to or from addr, on a datagram link: lost, duplicated, delayed or reordered as the profile tells, each copy dropped if the link has no room for it. It never waits.
func (l *link) send(b []byte, addr net.Addr) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.writeErr != nil {
		return l.writeErr
	}
	if l.random.chance(l.profile.Loss) {
		return nil
	}
	copies := 1
	if l.random.chance(l.profile.Duplicate) {
		copies = 2
	}
	now := time.Now()
	for range copies {
		if l.queued > 0 && l.queued+len(b) > l.profile.buffer() {
			continue
		}
		due := l.depart(now, len(b))
		if !l.random.chance(l.profile.Reorder) {
			due = due.Add(l.profile.delay(l.random))
		}
		l.push(b, addr, due)
	}
	return nil
}

// read waits for the first item to fall due and reads it into b: as much of it as b holds from a stream link, the rest kept for the next read, the whole datagram from a datagram link, cut to b. Once the link is shut and its items read, it returns the end of the link; it fails once dl is closed, even with an item due, or the link closed.
func (l *link) read(b []byte, dl <-chan struct{}) (int, net.Addr, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for {
		if passed(dl) {
			return 0, nil, os.ErrDeadlineExceeded
		}
		if l.closed {
			return 0, nil, net.ErrClosed
		}
		var wait time.Duration
		if len(l.items) > 0 {
			head := l.items[0]
			wait = time.Until(head.due)
			if wait <= 0 {
				n := copy(b, head.data)
				if l.stream && n < len(head.data) {
					head.data = head.data[n:]
					l.queued -= n
				} else {
					heap.Pop(&l.items)
					l.queued -= len(head.data)
				}
				l.notify()
				return n, head.addr, nil
			}
		} else if l.end != nil {
			return 0, nil, l.end
		}
		changed := l.changed
		l.mu.Unlock()
		var (
			timer *time.Timer
			due   <-chan time.Time
		)
		if wait > 0 {
			timer = time.NewTimer(wait)
			due = timer.C
		}
		select {
		case <-changed:
		case <-due:
		case <-dl:
		}
		if timer != nil {
			timer.Stop()
		}
		l.mu.Lock()
	}
}

// shut ends the sends on the link: what was sent is still read, and then end.
func (l *link) shut(end error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.writeErr != nil {
		return
	}
	l.writeErr, l.end = errShut, end
	l.notify()
}

// close drops what the link holds and fails its reads and sends.
func (l *link) close() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return
	}
	l.closed = true
	l.writeErr = net.ErrClosed
	l.items, l.queued = nil, 0
	close(l.done)
	l.notify()
}

// passed reports whether dl is closed; a nil dl never is.
func passed(dl <-chan struct{}) bool {
	select {
	case <-dl:
		return true
	default:
		return false
	}
}

// An item is what was sent on a link, due to be read at due.
type item struct {
	data []byte
	addr net.Addr
	due  time.Time
	// seq orders the items due at once as they were sent.
	seq uint64
}

// items is a heap of items, the first due at its root.
type items []*item

func (s items) Len() int { return len(s) }
func (s items) Less(i, j int) bool {
	if !s[i].due.Equal(s[j].due) {
		return s[i].due.Before(s[j].due)
	}
	return s[i].seq < s[j].seq
}
func (s items) Swap(i, j int) { s[i], s[j] = s[j], s[i] }
func (s *items) Push(x any)   { *s = append(*s, x.(*item)) }
func (s *items) Pop() any {
	old := *s
	it := old[len(old)-1]
	old[len(old)-1] = nil
	*s = old[:len(old)-1]
	return it
}
