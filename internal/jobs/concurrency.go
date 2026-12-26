package jobs

import "context"

// ScanConcurrencyFunc resolves the maximum concurrent full-scan jobs for one agent.
type ScanConcurrencyFunc func(context.Context, string) (int, error)

// WithScanConcurrencyPolicy configures dynamic per-agent full-scan concurrency.
func WithScanConcurrencyPolicy(provider ScanConcurrencyFunc) Option {
	return func(service *Service) { service.scanConcurrency = provider }
}

func (s *Service) fullScanConcurrency(ctx context.Context, agent string) int {
	if s.scanConcurrency == nil {
		return 1
	}
	limit, err := s.scanConcurrency(ctx, agent)
	if err != nil || limit < 1 || limit > 16 {
		return 1
	}
	return limit
}
