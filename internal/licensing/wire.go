package licensing

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
)

const (
	licenseKind    = "heemalscan-license"
	revocationKind = "heemalscan-license-revocation"
)

type artifact struct {
	Kind      string          `json:"kind"`
	Payload   json.RawMessage `json:"payload"`
	Signature string          `json:"signature"`
}

// The fixed Go structs establish field order and the grammar limits values to ASCII.
// Re-encoding rejects unknown and duplicate fields and alternative representations.
func canonical(data []byte, value any) bool {
	if err := json.Unmarshal(data, value); err != nil {
		return false
	}
	encoded, err := json.Marshal(value)
	return err == nil && bytes.Equal(encoded, data)
}

func signatureMessage(kind string, payload []byte) []byte {
	return append([]byte("HeemalScan/"+kind+"/v1\x00"), payload...)
}

func sign(kind string, value any, key ed25519.PrivateKey) ([]byte, error) {
	if len(key) != ed25519.PrivateKeySize {
		return nil, ErrInvalid
	}
	payload, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	sig := ed25519.Sign(key, signatureMessage(kind, payload))
	out, err := json.Marshal(artifact{Kind: kind, Payload: payload, Signature: base64.RawURLEncoding.EncodeToString(sig)})
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

func SignLicense(c Claims, key ed25519.PrivateKey) ([]byte, error) {
	if _, err := c.validate(); err != nil {
		return nil, err
	}
	return sign(licenseKind, c, key)
}

func SignRevocation(r Revocation, key ed25519.PrivateKey) ([]byte, error) {
	if _, err := r.validate(); err != nil {
		return nil, err
	}
	return sign(revocationKind, r, key)
}

func readArtifact(data []byte, kind string, value any) (artifact, error) {
	var out artifact
	if len(data) > MaxArtifactBytes || !canonical(bytes.TrimSuffix(data, []byte{'\n'}), &out) ||
		out.Kind != kind || !canonical(out.Payload, value) {
		return artifact{}, ErrInvalid
	}
	return out, nil
}
