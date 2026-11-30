package licensing

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"regexp"
	"slices"
	"time"
)

const (
	Version          = 1
	MaxTrialAgents   = 3
	MaxTrialDuration = 30 * 24 * time.Hour
	MaxAgents        = 2147483647
	MaxArtifactBytes = 16 * 1024
)

var (
	ErrInvalid     = errors.New("format atau klaim lisensi tidak valid")
	ErrUnknownKey  = errors.New("key_id penerbit tidak dipercaya")
	ErrSignature   = errors.New("tanda tangan lisensi tidak valid")
	ErrBinding     = errors.New("lisensi milik instalasi lain")
	ErrNotYetValid = errors.New("lisensi belum berlaku")
)

type Plan string

const (
	Trial        Plan = "trial"
	Subscription Plan = "subscription"
	Perpetual    Plan = "perpetual"
)

// Claims defines the ordered fields of a version 1 license.
type Claims struct {
	Version      int      `json:"version"`
	LicenseID    string   `json:"license_id"`
	Revision     int64    `json:"revision"`
	CustomerID   string   `json:"customer_id"`
	Binding      string   `json:"installation_public_key_hash"`
	Plan         Plan     `json:"plan"`
	MaxAgents    int      `json:"max_agents"`
	Features     []string `json:"features"`
	IssuedAt     string   `json:"issued_at"`
	ValidFrom    string   `json:"valid_from"`
	ExpiresAt    string   `json:"expires_at,omitempty"`
	UpdatesUntil string   `json:"updates_until"`
	KeyID        string   `json:"key_id"`
}

type Revocation struct {
	Version         int    `json:"version"`
	LicenseID       string `json:"license_id"`
	Binding         string `json:"installation_public_key_hash"`
	ThroughRevision int64  `json:"through_revision"`
	RevokedAt       string `json:"revoked_at"`
	Reason          string `json:"reason"`
	KeyID           string `json:"key_id"`
}

var (
	licenseIDPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	bindingPattern   = regexp.MustCompile(`^[a-f0-9]{64}$`)
	tokenPattern     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	featurePattern   = regexp.MustCompile(`^[a-z][a-z0-9_.-]{0,63}$`)
)

func ValidLicenseID(id string) bool {
	return id != "00000000-0000-0000-0000-000000000000" && licenseIDPattern.MatchString(id)
}

func InstallationBinding(key ed25519.PublicKey) (string, error) {
	if len(key) != ed25519.PublicKeySize {
		return "", ErrInvalid
	}
	digest := sha256.Sum256(key)
	return hex.EncodeToString(digest[:]), nil
}

type claimTimes struct {
	issued, valid, expires, updates time.Time
}

func parseDate(value string) (time.Time, error) {
	at, err := time.Parse(time.RFC3339, value)
	if err != nil || at.IsZero() || at.UTC().Format(time.RFC3339) != value {
		return time.Time{}, ErrInvalid
	}
	return at, nil
}

func (c Claims) times() (claimTimes, error) {
	var dates claimTimes
	var err error
	if dates.issued, err = parseDate(c.IssuedAt); err != nil {
		return dates, err
	}
	if dates.valid, err = parseDate(c.ValidFrom); err != nil {
		return dates, err
	}
	if dates.updates, err = parseDate(c.UpdatesUntil); err != nil {
		return dates, err
	}
	if c.ExpiresAt != "" {
		if dates.expires, err = parseDate(c.ExpiresAt); err != nil {
			return dates, err
		}
	}
	return dates, nil
}

func (c Claims) validate() (claimTimes, error) {
	var dates claimTimes
	if c.Version != Version || !ValidLicenseID(c.LicenseID) || c.Revision < 1 ||
		!tokenPattern.MatchString(c.CustomerID) || !bindingPattern.MatchString(c.Binding) || !tokenPattern.MatchString(c.KeyID) ||
		c.MaxAgents < 0 || c.MaxAgents > MaxAgents || c.Features == nil || len(c.Features) > 100 || !slices.IsSorted(c.Features) {
		return dates, ErrInvalid
	}
	for i, feature := range c.Features {
		if !featurePattern.MatchString(feature) || (i > 0 && feature == c.Features[i-1]) {
			return dates, ErrInvalid
		}
	}
	dates, err := c.times()
	if err != nil {
		return dates, err
	}
	if dates.valid.Before(dates.issued) || (c.Revision == 1 && dates.updates.Before(dates.valid)) ||
		(!dates.expires.IsZero() && !dates.expires.After(dates.valid)) {
		return dates, ErrInvalid
	}
	switch c.Plan {
	case Trial:
		if dates.expires.IsZero() || dates.expires.Sub(dates.issued) > MaxTrialDuration ||
			dates.updates.Before(dates.valid) || dates.updates.After(dates.expires) || c.MaxAgents > MaxTrialAgents {
			return dates, ErrInvalid
		}
	case Subscription:
		if dates.expires.IsZero() {
			return dates, ErrInvalid
		}
	case Perpetual:
	default:
		return dates, ErrInvalid
	}
	return dates, nil
}

func (r Revocation) validate() (time.Time, error) {
	if r.Version != Version || !ValidLicenseID(r.LicenseID) || !bindingPattern.MatchString(r.Binding) ||
		r.ThroughRevision < 1 || !tokenPattern.MatchString(r.KeyID) || (r.Reason != "revoked" && r.Reason != "transferred") {
		return time.Time{}, ErrInvalid
	}
	return parseDate(r.RevokedAt)
}
