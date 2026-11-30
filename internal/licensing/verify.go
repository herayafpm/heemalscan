package licensing

import (
	"crypto/ed25519"
	"encoding/base64"
	"slices"
	"time"
)

type Status string

const (
	Invalid Status = "invalid"
	Active  Status = "active"
	Expired Status = "expired"
	Revoked Status = "revoked"
)

type Verifier struct{ keys map[string]ed25519.PublicKey }

func NewVerifier(keys map[string]ed25519.PublicKey) (*Verifier, error) {
	if len(keys) == 0 {
		return nil, ErrUnknownKey
	}
	out := &Verifier{keys: make(map[string]ed25519.PublicKey, len(keys))}
	for id, key := range keys {
		if !tokenPattern.MatchString(id) || len(key) != ed25519.PublicKeySize {
			return nil, ErrInvalid
		}
		out.keys[id] = slices.Clone(key)
	}
	return out, nil
}

type Verified struct {
	claims       Claims
	status       Status
	updatesUntil time.Time
}

func (v Verified) Status() Status {
	if v.status == "" {
		return Invalid
	}
	return v.status
}

func (v Verified) Claims() Claims {
	claims := v.claims
	claims.Features = slices.Clone(claims.Features)
	return claims
}

func (v Verified) HasFeature(feature string) bool {
	return v.status == Active && slices.Contains(v.claims.Features, feature)
}

func (v Verified) AllowsEnrollment(existingAgents int) bool {
	return v.status == Active && existingAgents >= 0 && existingAgents < v.claims.MaxAgents
}

func (v Verified) AllowsUpdate(feature string, releasedAt time.Time) bool {
	return !releasedAt.IsZero() && v.HasFeature(feature) && !releasedAt.After(v.updatesUntil)
}

func (v *Verifier) verifySignature(out artifact, keyID string) error {
	key, known := v.keys[keyID]
	if !known {
		return ErrUnknownKey
	}
	sig, err := base64.RawURLEncoding.Strict().DecodeString(out.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize || base64.RawURLEncoding.EncodeToString(sig) != out.Signature ||
		!ed25519.Verify(key, signatureMessage(out.Kind, out.Payload), sig) {
		return ErrSignature
	}
	return nil
}

// Verify authenticates a license for the supplied installation key and clock.
// Revocations only take effect when a trusted signed artifact is supplied.
func (v *Verifier) Verify(data []byte, installation ed25519.PublicKey, now time.Time, revocations ...[]byte) (Verified, error) {
	var claims Claims
	out, err := readArtifact(data, licenseKind, &claims)
	if err != nil {
		return Verified{}, err
	}
	if err := v.verifySignature(out, claims.KeyID); err != nil {
		return Verified{}, err
	}
	dates, err := claims.validate()
	if err != nil {
		return Verified{}, err
	}
	binding, err := InstallationBinding(installation)
	if err != nil {
		return Verified{}, err
	}
	if binding != claims.Binding {
		return Verified{}, ErrBinding
	}
	if now.IsZero() {
		return Verified{}, ErrInvalid
	}
	if now.Before(dates.valid) {
		return Verified{}, ErrNotYetValid
	}
	result := Verified{claims: claims, status: Active, updatesUntil: dates.updates}
	if !dates.expires.IsZero() && !now.Before(dates.expires) {
		result.status = Expired
	}
	for _, data := range revocations {
		revocation, at, err := v.verifyRevocation(data)
		if err != nil {
			return Verified{}, err
		}
		if revocation.LicenseID == claims.LicenseID && revocation.Binding == claims.Binding &&
			claims.Revision <= revocation.ThroughRevision && !now.Before(at) {
			result.status = Revoked
		}
	}
	return result, nil
}

func (v *Verifier) VerifyRevocation(data []byte) (Revocation, error) {
	revocation, _, err := v.verifyRevocation(data)
	return revocation, err
}

func (v *Verifier) verifyRevocation(data []byte) (Revocation, time.Time, error) {
	var revocation Revocation
	out, err := readArtifact(data, revocationKind, &revocation)
	if err != nil {
		return Revocation{}, time.Time{}, err
	}
	if err := v.verifySignature(out, revocation.KeyID); err != nil {
		return Revocation{}, time.Time{}, err
	}
	at, err := revocation.validate()
	if err != nil {
		return Revocation{}, time.Time{}, err
	}
	return revocation, at, nil
}
