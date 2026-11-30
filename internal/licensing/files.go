package licensing

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"io"
	"os"
	"strings"
)

func ReadArtifactFile(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > MaxArtifactBytes {
		return nil, ErrInvalid
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, MaxArtifactBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > MaxArtifactBytes {
		return nil, ErrInvalid
	}
	return data, nil
}

type TrustFiles map[string]string

func (t *TrustFiles) Add(input string) error {
	id, path, ok := strings.Cut(input, "=")
	if !ok || !tokenPattern.MatchString(id) || path == "" || (*t)[id] != "" || len(*t) >= 64 {
		return ErrInvalid
	}
	if *t == nil {
		*t = TrustFiles{}
	}
	(*t)[id] = path
	return nil
}

func (t TrustFiles) Load() (map[string]ed25519.PublicKey, error) {
	keys := make(map[string]ed25519.PublicKey, len(t))
	for id, path := range t {
		key, err := ReadPublicKey(path)
		if err != nil {
			return nil, err
		}
		keys[id] = key
	}
	return keys, nil
}

func ReadPublicKey(path string) (ed25519.PublicKey, error) {
	data, err := ReadArtifactFile(path)
	if err != nil {
		return nil, err
	}
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "PUBLIC KEY" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return nil, ErrInvalid
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	key, ok := parsed.(ed25519.PublicKey)
	if err != nil || !ok {
		return nil, ErrInvalid
	}
	return key, nil
}
