package agentclient

import (
	"context"
	"sync"
)

type workerLimiter struct {
	mu      sync.Mutex
	limit   int
	active  int
	waiters []chan struct{}
}

func newWorkerLimiter(limit int) *workerLimiter {
	if limit < 1 {
		limit = 1
	}
	if limit > 32 {
		limit = 32
	}
	return &workerLimiter{limit: limit}
}

func (l *workerLimiter) setLimit(limit int) {
	if l == nil {
		return
	}
	if limit < 1 {
		limit = 1
	}
	if limit > 32 {
		limit = 32
	}
	l.mu.Lock()
	l.limit = limit
	l.wakeLocked()
	l.mu.Unlock()
}

func (l *workerLimiter) wakeLocked() {
	for _, waiter := range l.waiters {
		close(waiter)
	}
	l.waiters = nil
}

func (l *workerLimiter) acquire(ctx context.Context) bool {
	for {
		l.mu.Lock()
		if l.active < l.limit {
			l.active++
			l.mu.Unlock()
			return true
		}
		waiter := make(chan struct{})
		l.waiters = append(l.waiters, waiter)
		l.mu.Unlock()
		select {
		case <-ctx.Done():
			l.mu.Lock()
			for i, item := range l.waiters {
				if item == waiter {
					l.waiters = append(l.waiters[:i], l.waiters[i+1:]...)
					break
				}
			}
			l.mu.Unlock()
			return false
		case <-waiter:
		}
	}
}

func (l *workerLimiter) release() {
	if l == nil {
		return
	}
	l.mu.Lock()
	if l.active > 0 {
		l.active--
	}
	l.wakeLocked()
	l.mu.Unlock()
}
