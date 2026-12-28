package issuer

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/herayafpm/heemalscan/internal/licensing"
)

func TestSellerLifecycleAndKeyRotation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	path := filepath.Join(t.TempDir(), "seller.db")
	r, err := Open(ctx, path, true)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	a, one, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	b, two, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	v, err := licensing.NewVerifier(map[string]ed25519.PublicKey{"first": a, "second": b})
	if err != nil {
		t.Fatal(err)
	}
	initial, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	destination, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	firstBinding, err := licensing.InstallationBinding(initial)
	if err != nil {
		t.Fatal(err)
	}
	secondBinding, err := licensing.InstallationBinding(destination)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 11, 29, 0, 0, 0, 0, time.UTC)
	first, err := r.Apply(ctx, Change{Kind: "issue", CustomerID: "fixture", Plan: licensing.Trial, Binding: firstBinding, KeyID: "first"}, one, now)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := v.Verify(first.License, initial, now); err != nil || got.Claims().MaxAgents != 3 || got.Claims().ExpiresAt != now.Add(30*24*time.Hour).Format(time.RFC3339) {
		t.Fatalf("trial defaults: %+v %v", got, err)
	}
	change := Change{Kind: "renew", LicenseID: first.LicenseID, ExpectedRevision: 1, KeyID: "second"}
	if _, err := r.Apply(ctx, change, two, now); !errors.Is(err, ErrConflict) {
		t.Fatalf("trial renewed without a paid plan: %v", err)
	}
	change.Plan = licensing.Perpetual
	maxAgents := 12
	change.MaxAgents = &maxAgents
	change.Features = []string{"rule_updates", "advisory_updates"}
	change.UpdatesUntil = now.Add(45 * 24 * time.Hour).Format(time.RFC3339)
	wrongID := change
	wrongID.KeyID = "first"
	if _, err := r.Apply(ctx, wrongID, two, now.Add(time.Hour)); err == nil {
		t.Fatal("existing key ID accepted a different public key")
	}
	second, err := r.Apply(ctx, change, two, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Apply(ctx, change, two, now.Add(time.Hour)); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale revision accepted: %v", err)
	}
	at := now.Add(90 * 24 * time.Hour)
	third, err := r.Apply(ctx, Change{Kind: "transfer", LicenseID: first.LicenseID, ExpectedRevision: 2, KeyID: "second", Binding: secondBinding}, two, at)
	if err != nil {
		t.Fatal(err)
	}
	if old, err := v.Verify(second.License, initial, at, third.Revocation); err != nil || old.Status() != licensing.Revoked {
		t.Fatalf("old binding status %v: %v", old.Status(), err)
	}
	if trial, err := v.Verify(first.License, initial, at, third.Revocation); err != nil || trial.Status() != licensing.Revoked {
		t.Fatalf("older revision not revoked: %v %v", trial.Status(), err)
	}
	if got, err := v.Verify(third.License, destination, at, third.Revocation); err != nil || got.Status() != licensing.Active ||
		got.Claims().MaxAgents != 12 || got.Claims().UpdatesUntil != change.UpdatesUntil || got.Claims().ExpiresAt != "" {
		t.Fatalf("transfer altered terms or failed: %+v %v", got, err)
	}
	if _, err := v.Verify(third.License, initial, at); !errors.Is(err, licensing.ErrBinding) {
		t.Fatalf("old host can use transfer: %v", err)
	}
	revoke, err := r.Apply(ctx, Change{Kind: "revoke", LicenseID: first.LicenseID, ExpectedRevision: 3, KeyID: "second"}, two, at.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if proof, err := v.VerifyRevocation(revoke.Revocation); err != nil || proof.ThroughRevision != 3 || proof.Reason != "revoked" {
		t.Fatalf("invalid revocation: %+v %v", proof, err)
	}
	if got, err := v.Verify(third.License, destination, at.Add(time.Second), revoke.Revocation); err != nil || got.Status() != licensing.Revoked {
		t.Fatalf("destination not revoked: %v %v", got.Status(), err)
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	r, err = Open(ctx, path, false)
	if err != nil {
		t.Fatal(err)
	}
	recovered, err := r.Export(ctx, first.LicenseID, 3)
	if err != nil || !bytes.Equal(recovered.License, third.License) || !bytes.Equal(recovered.Revocation, third.Revocation) {
		t.Fatalf("transfer files lost after reopening: %v", err)
	}
	history, err := r.History(ctx, first.LicenseID)
	if err != nil || len(history) != 4 || history[0].Kind != "issue" || history[3].Kind != "revoke" {
		t.Fatalf("unexpected history: %+v %v", history, err)
	}
}
