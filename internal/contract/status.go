// Package contract contains wire types shared by the implemented HTTP routes.
package contract

import (
	"time"

	"github.com/herayafpm/heemalscan/internal/buildinfo"
)

type ComponentState string

const (
	Available      ComponentState = "available"
	NotConfigured  ComponentState = "not_configured"
	NotImplemented ComponentState = "not_implemented"
)

type Component struct {
	ID     string         `json:"id"`
	Status ComponentState `json:"status"`
}

type SystemStatus struct {
	Stage      string         `json:"stage"`
	Build      buildinfo.Info `json:"build"`
	Protection string         `json:"protection"`
	Components []Component    `json:"components"`
	CheckedAt  time.Time      `json:"checked_at"`
}

type Error struct {
	Code          string `json:"code"`
	Message       string `json:"message"`
	CorrelationID string `json:"correlation_id"`
	Retryable     bool   `json:"retryable"`
}
