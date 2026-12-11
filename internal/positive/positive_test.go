package positive

import (
	"testing"
	"time"
)

func TestOr(t *testing.T) {
	for _, tc := range []struct{ v, want time.Duration }{
		{time.Second, time.Second},
		{0, time.Minute},
		{-time.Second, time.Minute},
	} {
		if got := Or(tc.v, time.Minute); got != tc.want {
			t.Errorf("Or(%v, 1m) = %v, want %v", tc.v, got, tc.want)
		}
	}
}
