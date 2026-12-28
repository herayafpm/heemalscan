package agentclient

import (
	"bytes"
	"time"

	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/herayafpm/heemalscan/internal/licensing"
)

func (s *State) acceptEntitlement(proof *agentlink.Entitlement, now time.Time) error {
	now = latestTime(now, s.LicenseSeenAt)
	verifier, err := licensing.NewVerifier(s.LicenseKeys)
	if err != nil {
		return err
	}
	next, err := verifier.VerifyAssignment(s.AgentID, proof, now)
	if err != nil {
		return err
	}
	if s.Entitlement != nil {
		if !bytes.Equal(s.Entitlement.InstallationKey, proof.InstallationKey) {
			return licensing.ErrBinding
		}
		old, err := verifier.VerifyAssignment(s.AgentID, s.Entitlement, now)
		if err == nil {
			a, b := old.Claims(), next.Claims()
			if a.LicenseID == b.LicenseID && (b.Revision < a.Revision ||
				(b.Revision == a.Revision && old.Status() == licensing.Revoked && next.Status() != licensing.Revoked)) {
				return licensing.ErrConflict
			}
			if a.LicenseID != b.LicenseID && b.IssuedAt <= a.IssuedAt {
				return licensing.ErrConflict
			}
		}
	}
	s.Entitlement = proof
	s.LicenseSeenAt = latestTime(now, proof.CheckedAt)
	return nil
}

func (s State) AllowsPaidUpdate(feature string, releasedAt, now time.Time) bool {
	verifier, err := licensing.NewVerifier(s.LicenseKeys)
	if err != nil {
		return false
	}
	result, err := verifier.VerifyAssignment(s.AgentID, s.Entitlement, latestTime(now, s.LicenseSeenAt))
	return err == nil && result.AllowsUpdate(feature, releasedAt)
}

func latestTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return b
	}
	return a
}
