package licensing

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestLicenseVerification(t *testing.T) {
	issuer, signingKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	otherIssuer, otherSigningKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	installation, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	binding, err := InstallationBinding(installation)
	if err != nil {
		t.Fatal(err)
	}
	v, err := NewVerifier(map[string]ed25519.PublicKey{"current": issuer})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 11, 29, 0, 0, 0, 0, time.UTC)
	claim := Claims{Version: Version, LicenseID: "11111111-1111-4111-8111-111111111111", Revision: 1, CustomerID: "fixture",
		Binding: binding, Plan: Trial, MaxAgents: 3, Features: []string{"advisory_updates", "rule_updates"},
		IssuedAt: now.Format(time.RFC3339), ValidFrom: now.Format(time.RFC3339),
		ExpiresAt: now.Add(MaxTrialDuration).Format(time.RFC3339), UpdatesUntil: now.Add(MaxTrialDuration).Format(time.RFC3339), KeyID: "current"}
	data, err := SignLicense(claim, signingKey)
	if err != nil {
		t.Fatal(err)
	}
	repeated, err := SignLicense(claim, signingKey)
	if err != nil || !bytes.Equal(data, repeated) {
		t.Fatal("canonical signing is not deterministic")
	}
	ok, err := v.Verify(data, installation, now)
	if err != nil || ok.Status() != Active || !ok.AllowsEnrollment(2) || ok.AllowsEnrollment(3) || ok.AllowsEnrollment(-1) ||
		!ok.HasFeature("rule_updates") || ok.HasFeature("other") {
		t.Fatalf("incorrect verified entitlement: %+v %v", ok, err)
	}
	ok.Claims().Features[0] = "tampered"
	if !ok.HasFeature("advisory_updates") || ok.HasFeature("tampered") {
		t.Fatal("claims alias verified state")
	}
	if result, err := v.Verify(data, installation, now.Add(MaxTrialDuration)); err != nil || result.Status() != Expired ||
		result.AllowsEnrollment(0) || result.AllowsUpdate("rule_updates", now) {
		t.Fatalf("expiry boundary: %v %v", result.Status(), err)
	}
	wrong, err := SignLicense(claim, otherSigningKey)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name string
		data []byte
		key  ed25519.PublicKey
		at   time.Time
		want error
	}{
		{"modified claims", bytes.Replace(data, []byte(`"max_agents":3`), []byte(`"max_agents":2`), 1), installation, now, ErrSignature},
		{"signer mismatch", wrong, installation, now, ErrSignature},
		{"binding mismatch", data, otherIssuer, now, ErrBinding},
		{"not started", data, installation, now.Add(-time.Second), ErrNotYetValid},
		{"duplicate field", bytes.Replace(data, []byte(`"revision":1`), []byte(`"revision":1,"revision":1`), 1), installation, now, ErrInvalid},
		{"noncanonical envelope", append([]byte(" "), data...), installation, now, ErrInvalid},
		{"size limit", append(data, bytes.Repeat([]byte(" "), MaxArtifactBytes)...), installation, now, ErrInvalid},
	} {
		t.Run(test.name, func(t *testing.T) {
			result, err := v.Verify(test.data, test.key, test.at)
			if !errors.Is(err, test.want) || result.Status() != Invalid || result.AllowsEnrollment(0) {
				t.Fatalf("got %v and %v, want invalid with %v", result.Status(), err, test.want)
			}
		})
	}

	for _, test := range []struct {
		name   string
		change func(*Claims)
		want   error
	}{
		{"untrusted key", func(c *Claims) { c.KeyID = "untrusted" }, ErrUnknownKey},
		{"trial quota", func(c *Claims) { c.MaxAgents = 4 }, ErrInvalid},
		{"trial duration", func(c *Claims) { c.ExpiresAt = now.Add(MaxTrialDuration + time.Second).Format(time.RFC3339) }, ErrInvalid},
		{"impossible date", func(c *Claims) { c.ValidFrom = "2026-11-31T00:00:00Z" }, ErrInvalid},
		{"date order", func(c *Claims) { c.ValidFrom = now.Add(-time.Second).Format(time.RFC3339) }, ErrInvalid},
		{"initial update period", func(c *Claims) {
			c.Plan = Perpetual
			c.ExpiresAt = ""
			c.UpdatesUntil = now.Add(-time.Second).Format(time.RFC3339)
		}, ErrInvalid},
		{"timezone alternate", func(c *Claims) { c.ValidFrom = strings.Replace(c.ValidFrom, "Z", "+00:00", 1) }, ErrInvalid},
		{"missing subscription expiry", func(c *Claims) { c.Plan = Subscription; c.ExpiresAt = "" }, ErrInvalid},
		{"duplicate feature", func(c *Claims) { c.Features = []string{"rule_updates", "rule_updates"} }, ErrInvalid},
		{"unrecognized version", func(c *Claims) { c.Version = 2 }, ErrInvalid},
	} {
		t.Run(test.name, func(t *testing.T) {
			changed := claim
			test.change(&changed)
			signed, err := sign(licenseKind, changed, signingKey)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = v.Verify(signed, installation, now); !errors.Is(err, test.want) {
				t.Fatalf("got %v want %v", err, test.want)
			}
		})
	}

	claim.Plan, claim.ExpiresAt = Perpetual, ""
	claim.Revision = 2
	claim.UpdatesUntil = now.Add(-time.Hour).Format(time.RFC3339)
	perpetual, err := SignLicense(claim, signingKey)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := v.Verify(perpetual, installation, now.Add(365*24*time.Hour))
	cutoff := now.Add(-time.Hour)
	if err != nil || verified.Status() != Active || !verified.HasFeature("rule_updates") ||
		!verified.AllowsUpdate("rule_updates", cutoff) || verified.AllowsUpdate("rule_updates", cutoff.Add(time.Second)) ||
		verified.AllowsUpdate("unlicensed", cutoff) || verified.AllowsUpdate("rule_updates", time.Time{}) {
		t.Fatalf("perpetual update rights: %+v %v", verified, err)
	}
	var doc artifact
	if err := json.Unmarshal(perpetual, &doc); err != nil {
		t.Fatal(err)
	}
	doc.Kind = revocationKind
	crossKind, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Verify(crossKind, installation, now); !errors.Is(err, ErrInvalid) {
		t.Fatalf("cross-kind input accepted: %v", err)
	}
}
