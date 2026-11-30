package advisories

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"os"
	"regexp"
	"time"
)

const offlineMagic = "HSADV1\n"
const signatureContext = "HeemalScan advisory package v1\x00"
const maxManifest = 4096
const MaxPackageBytes = int64(MaxSourceArchiveBytes + maxManifest + len(offlineMagic) + 4 + ed25519.SignatureSize)
const maxSerial = 9007199254740991

var digestPattern = regexp.MustCompile(`^[a-f0-9]{64}$`)

type Manifest struct {
	Schema       int       `json:"schema_version"`
	Source       string    `json:"source"`
	Serial       int64     `json:"serial"`
	DataAt       time.Time `json:"data_at"`
	ArchiveBytes int64     `json:"archive_bytes"`
	SHA256       string    `json:"sha256"`
	KeyID        string    `json:"key_id"`
}

func (m Manifest) valid() bool {
	feed, supported := Lookup(m.Source)
	return m.Schema == 1 && supported && m.Serial > 0 && m.Serial <= maxSerial &&
		m.DataAt.Year() >= 1970 && !m.DataAt.After(time.Now().Add(5*time.Minute)) &&
		m.ArchiveBytes > 0 && m.ArchiveBytes <= feed.ArchiveLimit() &&
		digestPattern.MatchString(m.SHA256) && digestPattern.MatchString(m.KeyID)
}

func publicKeyID(key ed25519.PublicKey) string {
	value := sha256.Sum256(key)
	return hex.EncodeToString(value[:])
}

func parseKey(path, kind string) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, 8193))
	defer clear(raw)
	if err != nil || len(raw) > 8192 {
		return nil, ErrInvalid
	}
	block, rest := pem.Decode(raw)
	if block == nil || block.Type != kind || len(bytes.TrimSpace(rest)) != 0 {
		return nil, ErrInvalid
	}
	return block.Bytes, nil
}

func ReadPublicKey(path string) (ed25519.PublicKey, error) {
	raw, err := parseKey(path, "PUBLIC KEY")
	if err != nil {
		return nil, err
	}
	parsed, err := x509.ParsePKIXPublicKey(raw)
	key, ok := parsed.(ed25519.PublicKey)
	if err != nil || !ok {
		return nil, ErrInvalid
	}
	return key, nil
}

func ReadPrivateKey(path string) (ed25519.PrivateKey, error) {
	raw, err := parseKey(path, "PRIVATE KEY")
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	parsed, err := x509.ParsePKCS8PrivateKey(raw)
	key, ok := parsed.(ed25519.PrivateKey)
	if err != nil || !ok {
		return nil, ErrInvalid
	}
	return key, nil
}

func WritePackage(ctx context.Context, output io.Writer, input io.Reader, key ed25519.PrivateKey, source string, serial int64, dataAt time.Time) error {
	feed, ok := Lookup(source)
	if !ok || len(key) != ed25519.PrivateKeySize || serial < 1 || serial > maxSerial {
		return ErrInvalid
	}
	staged, err := stageArchive(ctx, input, feed.ArchiveLimit())
	if err != nil {
		return err
	}
	defer staged.close()
	manifest := Manifest{Schema: 1, Source: source, Serial: serial, DataAt: dataAt.UTC(), ArchiveBytes: staged.size,
		SHA256: staged.digest, KeyID: publicKeyID(key.Public().(ed25519.PublicKey))}
	if !manifest.valid() {
		return ErrInvalid
	}
	a, err := readDataset(ctx, staged, feed)
	if err != nil {
		return err
	}
	for i := range a.count {
		if _, err := a.read(i); err != nil {
			return err
		}
	}
	payload, err := json.Marshal(manifest)
	if err != nil {
		return err
	}
	signature := ed25519.Sign(key, append([]byte(signatureContext), payload...))
	header := binary.BigEndian.AppendUint32([]byte(offlineMagic), uint32(len(payload)))
	header = append(header, payload...)
	header = append(header, signature...)
	if _, err := output.Write(header); err != nil {
		return err
	}
	_, err = io.Copy(output, contextReader{ctx: ctx, reader: io.NewSectionReader(staged.file, 0, staged.size)})
	return err
}

func readManifest(input io.Reader, key ed25519.PublicKey) (Manifest, []byte, error) {
	var manifest Manifest
	if len(key) != ed25519.PublicKeySize {
		return manifest, nil, ErrSignature
	}
	var header [len(offlineMagic) + 4]byte
	if _, err := io.ReadFull(input, header[:]); err != nil || string(header[:len(offlineMagic)]) != offlineMagic {
		return manifest, nil, ErrInvalid
	}
	size := binary.BigEndian.Uint32(header[len(offlineMagic):])
	if size == 0 || size > maxManifest {
		return manifest, nil, ErrInvalid
	}
	payload := make([]byte, size)
	var signature [ed25519.SignatureSize]byte
	if _, err := io.ReadFull(input, payload); err != nil {
		return manifest, nil, ErrInvalid
	}
	if _, err := io.ReadFull(input, signature[:]); err != nil {
		return manifest, nil, ErrInvalid
	}
	if !ed25519.Verify(key, append([]byte(signatureContext), payload...), signature[:]) {
		return manifest, nil, ErrSignature
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&manifest) != nil || decoder.Decode(new(any)) != io.EOF || !manifest.valid() {
		return Manifest{}, nil, ErrInvalid
	}
	if manifest.KeyID != publicKeyID(key) {
		return Manifest{}, nil, ErrSignature
	}
	digest := sha256.Sum256(payload)
	return manifest, digest[:], nil
}
