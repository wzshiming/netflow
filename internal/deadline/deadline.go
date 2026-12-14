// Package deadline provides the read deadline of a conn whose reads wait on a
// channel, which capture.Session and flowtest.Session share.
package deadline

import (
	"sync"
	"time"
)

// Passed is a deadline that has passed, which interrupts a read under way when
// it is set.
var Passed = time.Unix(1, 0)

// Deadline closes the channel of Wait once the time last set passes; setting
// it again reopens the channel. A waiter holding the channel sees every later
// time set before it passed. The zero value has no deadline and is ready to
// use. A Deadline must not be copied after first use.
type Deadline struct {
	mu     sync.Mutex
	timer  *time.Timer
	passed chan struct{}
}

// Set sets the deadline to t; the zero time clears it.
func (d *Deadline) Set(t time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.passed == nil {
		d.passed = make(chan struct{})
	}
	if d.timer != nil && !d.timer.Stop() {
		// The timer fired, so its callback closes passed.
		<-d.passed
	}
	d.timer = nil
	wait := time.Until(t)
	select {
	case <-d.passed:
		if t.IsZero() || wait > 0 {
			d.passed = make(chan struct{})
		}
	default:
	}
	switch {
	case t.IsZero():
	case wait > 0:
		passed := d.passed
		d.timer = time.AfterFunc(wait, func() { close(passed) })
	default:
		select {
		case <-d.passed:
		default:
			close(d.passed)
		}
	}
}

// Wait returns the channel closed once the deadline passed.
func (d *Deadline) Wait() <-chan struct{} {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.passed == nil {
		d.passed = make(chan struct{})
	}
	return d.passed
}
