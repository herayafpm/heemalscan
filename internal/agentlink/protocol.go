// Package agentlink defines the wire contract and agent certificate checks.
package agentlink

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"regexp"
	"strings"
	"time"
)

const RenewBefore = 10 * 24 * time.Hour
const ProtocolVersion = "1"
const ProtocolHeader = "X-HeemalScan-Protocol"

var IDPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

type Enrollment struct {
	Token   string `json:"token"`
	Name    string `json:"name"`
	Version string `json:"version"`
	CSR     string `json:"csr_pem"`
}

type Certificate struct {
	AgentID     string       `json:"agent_id"`
	PEM         string       `json:"certificate_pem"`
	CA          string       `json:"ca_pem"`
	ExpiresAt   time.Time    `json:"expires_at"`
	Entitlement *Entitlement `json:"entitlement,omitempty"`
}

type Renewal struct {
	CSR string `json:"csr_pem"`
}

type Heartbeat struct {
	Version        string        `json:"version"`
	Sequence       *int64        `json:"sequence"`
	PolicyRevision *int          `json:"policy_revision,omitempty"`
	Health         string        `json:"health"`
	Capabilities   []string      `json:"capabilities,omitempty"`
	Metrics        *AgentMetrics `json:"metrics,omitempty"`
}

type HeartbeatAck struct {
	ServerTime            time.Time    `json:"server_time"`
	Entitlement           *Entitlement `json:"entitlement,omitempty"`
	HeartbeatSeconds      int          `json:"heartbeat_seconds,omitempty"`
	SpoolQuotaMiB         int          `json:"spool_quota_mib,omitempty"`
	FullScanConcurrency   int          `json:"full_scan_concurrency,omitempty"`
	FileWorkerConcurrency int          `json:"file_worker_concurrency,omitempty"`
}

type Entitlement struct {
	License         []byte    `json:"license_envelope"`
	InstallationKey []byte    `json:"installation_public_key"`
	Assignment      []byte    `json:"assignment_proof"`
	Revocation      []byte    `json:"revocation,omitempty"`
	CheckedAt       time.Time `json:"checked_at"`
}

type Target struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Kind   string `json:"kind"`
	Status string `json:"status"`
}

func PEM(kind string, der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}))
}

func ParsePEM(value, kind string) ([]byte, error) {
	value = strings.TrimSpace(value)
	if !strings.HasPrefix(value, "-----BEGIN "+kind+"-----\n") && !strings.HasPrefix(value, "-----BEGIN "+kind+"-----\r\n") {
		return nil, errors.New("invalid PEM block")
	}
	block, rest := pem.Decode([]byte(value))
	if block == nil || len(strings.TrimSpace(string(rest))) != 0 || block.Type != kind || len(block.Headers) != 0 {
		return nil, errors.New("invalid PEM block")
	}
	return block.Bytes, nil
}

func ParseCSR(value string) (ed25519.PublicKey, error) {
	der, err := ParsePEM(value, "CERTIFICATE REQUEST")
	if err != nil {
		return nil, err
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil || csr.CheckSignature() != nil {
		return nil, errors.New("invalid certificate request")
	}
	key, ok := csr.PublicKey.(ed25519.PublicKey)
	if !ok || csr.SignatureAlgorithm != x509.PureEd25519 {
		return nil, errors.New("agent key must use Ed25519")
	}
	return key, nil
}

func CSR(key ed25519.PrivateKey) (string, error) {
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		return "", err
	}
	return PEM("CERTIFICATE REQUEST", der), nil
}

func ParseKey(value string) (ed25519.PrivateKey, error) {
	der, err := ParsePEM(value, "PRIVATE KEY")
	if err != nil {
		return nil, err
	}
	v, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, err
	}
	key, ok := v.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("private key must use Ed25519")
	}
	return key, nil
}

func ParseCertificate(value string) (*x509.Certificate, error) {
	der, err := ParsePEM(value, "CERTIFICATE")
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}
