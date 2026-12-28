//go:build !linux

package agentclient

import "github.com/herayafpm/heemalscan/internal/agentlink"

func (s *HealthSampler) sampleHost(string) agentlink.AgentMetrics {
	return agentlink.AgentMetrics{}
}
