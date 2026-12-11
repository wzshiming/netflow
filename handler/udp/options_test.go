package udp

import "testing"

func TestQueueLenDefaultsUnlessPositive(t *testing.T) {
	for n, want := range map[int]int{0: relayQueueLen, -1: relayQueueLen, 3: 3} {
		if got := (&Handler{QueueSize: n}).queueLen(); got != want {
			t.Errorf("QueueSize %d = %d, want %d", n, got, want)
		}
	}
}

func TestMaxTargetsDefaultsUnlessSet(t *testing.T) {
	for n, want := range map[int]int{0: relayMaxTargets, -1: -1, 3: 3} {
		if got := (&Handler{MaxTargets: n}).maxTargets(); got != want {
			t.Errorf("MaxTargets %d = %d, want %d", n, got, want)
		}
	}
}
