package licensing

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"time"

	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/jackc/pgx/v5"
)

func assignmentMessage(agent string, proof *agentlink.Entitlement) []byte {
	licenseHash := sha256.Sum256(proof.License)
	revocationHash := sha256.Sum256(proof.Revocation)
	message := []byte("HeemalScan/agent-assignment/v1\x00" + agent + "\x00" + proof.CheckedAt.UTC().Format(time.RFC3339Nano) + "\x00")
	return append(append(message, licenseHash[:]...), revocationHash[:]...)
}

func (s *Customer) Assignment(agent string, document []byte) *agentlink.Entitlement {
	return s.assignmentAt(agent, document, nil, s.now().UTC())
}

func (s *Customer) assignmentAt(agent string, document, revocation []byte, checked time.Time) *agentlink.Entitlement {
	if len(document) == 0 {
		return nil
	}
	proof := &agentlink.Entitlement{License: document, InstallationKey: s.public, Revocation: revocation, CheckedAt: checked}
	proof.Assignment = ed25519.Sign(s.key, assignmentMessage(agent, proof))
	return proof
}

func (s *Customer) AgentEntitlement(ctx context.Context, agent string) (*agentlink.Entitlement, error) {
	var proof *agentlink.Entitlement
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		state, err := s.evaluate(ctx, tx)
		if err == nil && state.status != Invalid && state.status != Unlicensed {
			proof = s.assignmentAt(agent, state.document, state.revocation, state.now)
		}
		return err
	})
	return proof, err
}

func (v *Verifier) VerifyAssignment(agent string, proof *agentlink.Entitlement, now time.Time) (Verified, error) {
	if proof == nil || proof.CheckedAt.IsZero() || !agentlink.IDPattern.MatchString(agent) || len(proof.License) > MaxArtifactBytes || len(proof.Revocation) > MaxArtifactBytes ||
		len(proof.InstallationKey) != ed25519.PublicKeySize || len(proof.Assignment) != ed25519.SignatureSize ||
		!ed25519.Verify(proof.InstallationKey, assignmentMessage(agent, proof), proof.Assignment) {
		return Verified{}, ErrSignature
	}
	if now.Before(proof.CheckedAt) {
		now = proof.CheckedAt
	}
	if len(proof.Revocation) > 0 {
		return v.Verify(proof.License, proof.InstallationKey, now, proof.Revocation)
	}
	return v.Verify(proof.License, proof.InstallationKey, now)
}
