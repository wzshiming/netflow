package capture

import (
	"sync"
	"time"
)

// deadline closes its passed channel once the time last set passes; setting it again reopens the channel.
type deadline struct {
	mu     sync.Mutex
	timer  *time.Timer
	passed chan struct{}
}

func newDeadline() deadline { return deadline{passed: make(chan struct{})} }

func (d *deadline) set(t time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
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

func (d *deadline) wait() <-chan struct{} {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.passed
}
