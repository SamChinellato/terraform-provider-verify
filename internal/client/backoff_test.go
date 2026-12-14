package client

import (
	"testing"
	"time"
)

func TestBackoff(t *testing.T) {
	for _, tc := range []struct {
		attempt    int
		retryAfter string
		want       time.Duration
	}{
		{1, "", time.Second},
		{2, "", 2 * time.Second},
		{3, "", 4 * time.Second},
		{1, "5", 5 * time.Second},
		{1, "0", time.Second},       // ignored
		{1, "600", time.Second},     // too long, ignored
		{1, "garbage", time.Second}, // ignored
	} {
		if got := backoff(time.Second, tc.attempt, tc.retryAfter); got != tc.want {
			t.Errorf("backoff(%d, %q) = %v, want %v", tc.attempt, tc.retryAfter, got, tc.want)
		}
	}
}
