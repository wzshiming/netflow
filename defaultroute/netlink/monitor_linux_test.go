//go:build linux

package netlink

import (
	"testing"
	"time"
)

func TestMonitorCloseEndsWait(t *testing.T) {
	m, err := Subscribe(RouteGroups)
	if err != nil {
		t.Skipf("Subscribe: %v", err)
	}
	waited := make(chan error, 1)
	go func() { waited <- m.Wait() }()
	time.Sleep(10 * time.Millisecond)
	m.Close()
	select {
	case err := <-waited:
		if err == nil {
			t.Error("Wait after Close = nil, want an error")
		}
	case <-time.After(5 * time.Second):
		t.Error("Wait did not return within 5s of Close")
	}
}
