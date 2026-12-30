//go:build !linux || (!amd64 && !arm64)

package agentclient

import (
	"context"
	"net/http"
)

func runGitScan(context.Context, *Spool, State, *Scanner, *http.Client) error {
	return nil
}
