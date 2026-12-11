package deadline

import (
	"testing"
	"time"
)

// testWait bounds how long a test waits for a deadline to pass.
const testWait = 5 * time.Second

func passed(c <-chan struct{}) bool {
	select {
	case <-c:
		return true
	default:
		return false
	}
}

func TestZeroValueNeverPasses(t *testing.T) {
	var d Deadline
	if passed(d.Wait()) {
		t.Fatal("the zero Deadline has passed, want no deadline")
	}
}

func TestDeadlinePassesAtItsTime(t *testing.T) {
	var d Deadline
	waiting := d.Wait()
	d.Set(time.Now().Add(10 * time.Millisecond))
	select {
	case <-waiting:
	case <-time.After(testWait):
		t.Fatalf("a deadline 10ms ahead had not passed after %v", testWait)
	}
}

func TestPastDeadlinePassesAtOnce(t *testing.T) {
	var d Deadline
	d.Set(time.Now().Add(-time.Second))
	if !passed(d.Wait()) {
		t.Fatal("a deadline set in the past has not passed")
	}
}

func TestSettingAgainReopens(t *testing.T) {
	var d Deadline
	d.Set(time.Now().Add(-time.Second))
	d.Set(time.Time{})
	if passed(d.Wait()) {
		t.Fatal("a cleared deadline has passed, want none")
	}
	d.Set(time.Now().Add(-time.Second))
	d.Set(time.Now().Add(time.Hour))
	if passed(d.Wait()) {
		t.Fatal("a deadline an hour ahead has passed")
	}
}

func TestWaiterSeesALaterTime(t *testing.T) {
	var d Deadline
	d.Set(time.Now().Add(time.Hour))
	waiting := d.Wait()
	d.Set(time.Now().Add(10 * time.Millisecond))
	select {
	case <-waiting:
	case <-time.After(testWait):
		t.Fatalf("a waiter on a deadline moved from an hour to 10ms ahead had not woken after %v", testWait)
	}
}
