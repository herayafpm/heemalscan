package agentclient

import (
	"context"
	"testing"
	"time"
)

func TestWorkerLimiterDynamicLimit(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	limiter := newWorkerLimiter(1)
	if !limiter.acquire(ctx) {
		t.Fatal("first acquire failed")
	}
	acquired := make(chan bool, 1)
	go func() { acquired <- limiter.acquire(ctx) }()
	select {
	case <-acquired:
		t.Fatal("limit 1 allowed concurrent acquire")
	case <-time.After(20 * time.Millisecond):
	}
	limiter.setLimit(2)
	select {
	case ok := <-acquired:
		if !ok {
			t.Fatal("acquire failed after limit increase")
		}
	case <-time.After(time.Second):
		t.Fatal("limit increase did not wake waiter")
	}
	limiter.release()
	limiter.release()
	limiter.setLimit(1)
	if !limiter.acquire(ctx) {
		t.Fatal("limiter rejected acquire")
	}
	blocked, stop := context.WithCancel(context.Background())
	stop()
	if limiter.acquire(blocked) {
		t.Fatal("canceled context acquired worker")
	}
	limiter.release()
}
