// Package licensing defines the authorization boundary for licensed operations.
package licensing

import (
	"context"
	"errors"
)

var ErrDenied = errors.New("license entitlement denied")

type Operation string

const (
	EnrollAgent       Operation = "enroll_agent"
	ScanAuthorized    Operation = "scan_authorized"
	RecoverQuarantine Operation = "recover_quarantine"
	InstallPaidUpdate Operation = "install_paid_update"
)

type Request struct {
	InstallationID string
	Operation      Operation
	// ResourceID identifies the authorized target, quarantine item, or update.
	// Enrollment can use the proposed agent identity.
	ResourceID string
}

// Authorizer evaluates verified license state and entitlement. Callers must
// enforce user permissions independently and reserve enrollment quota atomically.
type Authorizer interface {
	Authorize(context.Context, Request) error
}
