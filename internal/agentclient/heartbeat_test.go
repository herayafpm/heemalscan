package agentclient

import (
	"testing"
	"time"
)

func TestHeartbeatInterval(t *testing.T) {
	for _, tc := range []struct {
		seconds int
		want    time.Duration
	}{
		{0, time.Minute},
		{4, time.Minute},
		{5, 5 * time.Second},
		{90, 90 * time.Second},
		{1800, 30 * time.Minute},
		{1801, time.Minute},
	} {
		if got := heartbeatInterval(tc.seconds); got != tc.want {
			t.Errorf("heartbeatInterval(%d) = %v, want %v", tc.seconds, got, tc.want)
		}
	}
}
