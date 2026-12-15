// Package idle ends what goes quiet: it calls a func once a duration passes without activity.
//
// It is a copy of the package of the same name internal to netflow: this module
// may import no internal package of netflow, which keeps no compatibility
// with the netflow this module requires.
package idle

import (
	"context"
	"sync"
	"sync/atomic"
	"time"
)

// After calls onIdle once d passes without a touch; stop cancels it, and
// reports whether it did so before onIdle was called. A touch after onIdle
// was called watches for d anew, until stop.
//
// A touch only notes its time, which is what a relay calls at each datagram:
// the timer is not reset then, but when it fires early, set for the time left
// since the last touch.
func After(d time.Duration, onIdle func()) (touch func(), stop func() bool) {
	w := &watch{d: d, onIdle: onIdle, start: time.Now()}
	w.mu.Lock()
	w.timer = time.AfterFunc(d, w.check)
	w.mu.Unlock()
	return w.touch, w.stop
}

// Bind calls end once ctx ends or d passes without a touch, as After does; stop
// ends both watches. It is the lifetime of a session, which a relay touches at
// each datagram.
func Bind(ctx context.Context, d time.Duration, end func()) (touch func(), stop func()) {
	stopCtx := context.AfterFunc(ctx, end)
	touch, stopIdle := After(d, end)
	return touch, func() {
		stopIdle()
		stopCtx()
	}
}

type watch struct {
	d      time.Duration
	onIdle func()
	// start is what the times of last are counted from, on the monotonic clock.
	start time.Time
	// last is the time of the last touch, since start.
	last atomic.Int64
	// fired is set once onIdle is called, until a touch watches anew.
	fired atomic.Bool

	mu      sync.Mutex
	timer   *time.Timer
	stopped bool
}

func (w *watch) now() int64 { return int64(time.Since(w.start)) }

func (w *watch) touch() {
	w.last.Store(w.now())
	if !w.fired.Load() {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.fired.Load() && !w.stopped {
		w.fired.Store(false)
		w.timer.Reset(w.d)
	}
}

// check calls onIdle if d passed since the last touch, and else sets the timer for the time left.
func (w *watch) check() {
	w.mu.Lock()
	if w.stopped {
		w.mu.Unlock()
		return
	}
	if quiet := time.Duration(w.now() - w.last.Load()); quiet < w.d {
		w.timer.Reset(w.d - quiet)
		w.mu.Unlock()
		return
	}
	w.fired.Store(true)
	w.mu.Unlock()
	w.onIdle()
}

func (w *watch) stop() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	stopped := !w.stopped && !w.fired.Load()
	w.stopped = true
	w.timer.Stop()
	return stopped
}
