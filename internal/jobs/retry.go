package jobs

import (
	"context"
	"time"
)

const maxRetryAttempts = 20

// RetryPolicy controls job attempt limits and exponential retry backoff.
type RetryPolicy struct {
	Initial     time.Duration
	Max         time.Duration
	MaxAttempts int
}

// RetryPolicyFunc resolves the effective retry policy for one agent.
type RetryPolicyFunc func(context.Context, string) (RetryPolicy, error)

// Option customizes the job service.
type Option func(*Service)

// WithRetryPolicy configures dynamic retry settings per agent.
func WithRetryPolicy(provider RetryPolicyFunc) Option {
	return func(service *Service) { service.retryPolicy = provider }
}

var defaultRetryPolicy = RetryPolicy{Initial: 5 * time.Second, Max: 5 * time.Minute, MaxAttempts: 5}

func normalizeRetryPolicy(policy RetryPolicy) RetryPolicy {
	if policy.Initial <= 0 {
		policy.Initial = defaultRetryPolicy.Initial
	}
	if policy.Max <= 0 {
		policy.Max = defaultRetryPolicy.Max
	}
	if policy.Max < policy.Initial {
		policy.Max = policy.Initial
	}
	if policy.MaxAttempts < 1 || policy.MaxAttempts > maxRetryAttempts {
		policy.MaxAttempts = defaultRetryPolicy.MaxAttempts
	}
	return policy
}

func (s *Service) policy(ctx context.Context, agent string) RetryPolicy {
	if s.retryPolicy == nil {
		return defaultRetryPolicy
	}
	policy, err := s.retryPolicy(ctx, agent)
	if err != nil {
		return defaultRetryPolicy
	}
	return normalizeRetryPolicy(policy)
}

func backoff(policy RetryPolicy, attempt int) time.Duration {
	policy = normalizeRetryPolicy(policy)
	delay := policy.Initial
	if attempt < 1 {
		attempt = 1
	}
	for step := 1; step < attempt; step++ {
		if delay >= policy.Max/2 {
			return policy.Max
		}
		delay *= 2
		if delay >= policy.Max {
			return policy.Max
		}
	}
	return delay
}
