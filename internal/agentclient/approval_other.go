//go:build !linux || (!amd64 && !arm64)

package agentclient

import (
	"context"

	"github.com/herayafpm/heemalscan/internal/filepipe"
	"github.com/herayafpm/heemalscan/internal/workerbox"
)

func ApproveTarget(context.Context, *Spool, State, string, string, workerbox.Options) error {
	return workerbox.ErrUnavailable
}

func InspectTargetFile(context.Context, *Spool, State, string, string, workerbox.Options) filepipe.Result {
	return filepipe.Result{Status: "failed", Reason: "sandbox_unavailable"}
}

func (*Scanner) Watch(context.Context, func() State, func(error)) {}

func (*Scanner) ScanJob(context.Context, State, string, string) ScanOutcome {
	return ScanOutcome{Status: "failed", Code: "sandbox_unavailable"}
}

func (*Scanner) ScanScheduled(context.Context, State, string, string) ScanOutcome {
	return ScanOutcome{Status: "failed", Code: "sandbox_unavailable"}
}
