//go:build !linux

package agentclient

import "heemalscan.local/heemalscan/internal/agentlink"

func (s *HealthSampler) sampleHost(string) agentlink.AgentMetrics {
	return agentlink.AgentMetrics{}
}
