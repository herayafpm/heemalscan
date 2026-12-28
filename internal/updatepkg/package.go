// Package updatepkg authenticates bounded offline update packages.
package updatepkg

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"regexp"
	"time"

	"github.com/herayafpm/heemalscan/internal/advisories"
	"github.com/herayafpm/heemalscan/internal/detect"
	"github.com/herayafpm/heemalscan/internal/versioncmp"
)

const Magic = "HSUPD1\n"
const maxManifest = 4096
const maxPayload = 64 * 1024 * 1024
const MaxEnvelope = advisories.MaxSourceArchiveBytes + maxManifest + len(Magic) + 4 + ed25519.SignatureSize
const MaxRuleEnvelope = detect.MaxRuleSetBytes + maxManifest + len(Magic) + 4 + ed25519.SignatureSize
const MaxSignatureEnvelope = detect.MaxSignatureBytes + maxManifest + len(Magic) + 4 + ed25519.SignatureSize

var (
	ErrInvalid      = errors.New("format paket pembaruan tidak valid")
	ErrUntrusted    = errors.New("tanda tangan atau integritas paket pembaruan tidak valid")
	ErrIncompatible = errors.New("paket pembaruan tidak kompatibel dengan versi engine")
	ErrTooLarge     = errors.New("paket pembaruan melebihi batas ukuran")
	token           = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	hash            = regexp.MustCompile(`^[0-9a-f]{64}$`)
	provenance      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,191}$`)
)

type Manifest struct {
	Schema        int    `json:"schema_version"`
	Kind          string `json:"kind"`
	Channel       string `json:"channel"`
	Version       string `json:"version"`
	Serial        int64  `json:"serial"`
	ReleasedAt    string `json:"released_at"`
	MinimumEngine string `json:"minimum_engine_version"`
	DataAt        string `json:"data_at,omitempty"`
	Provenance    string `json:"provenance"`
	KeyID         string `json:"key_id"`
	Bytes         int64  `json:"payload_bytes"`
	SHA256        string `json:"sha256"`
}

func (m Manifest) Feature() string {
	switch m.Kind {
	case "rules", "signatures":
		return "paid_rules"
	case "advisory":
		return "paid_advisories"
	case "software":
		return "paid_software"
	default:
		return ""
	}
}

func (m Manifest) Release() time.Time {
	date, _ := time.Parse(time.RFC3339, m.ReleasedAt)
	return date
}

func (m Manifest) DataTime() time.Time {
	date, _ := time.Parse(time.RFC3339, m.DataAt)
	return date
}

func (m Manifest) capacity() int64 {
	if m.Kind == "rules" {
		return detect.MaxRuleSetBytes
	}
	if m.Kind == "signatures" {
		return detect.MaxSignatureBytes
	}
	if m.Kind == "advisory" {
		if source, ok := advisories.Lookup(m.Channel); ok {
			return source.ArchiveLimit()
		}
	}
	return maxPayload
}

func utcDate(s string) (time.Time, bool) {
	at, err := time.Parse(time.RFC3339, s)
	return at, err == nil && !at.IsZero() && at.UTC().Format(time.RFC3339) == s
}

func (m Manifest) validate(now time.Time) error {
	if m.Schema != 1 || m.Serial < 1 || m.Serial > 9007199254740991 || !token.MatchString(m.KeyID) ||
		!token.MatchString(m.Version) || !token.MatchString(m.MinimumEngine) ||
		!provenance.MatchString(m.Provenance) || !hash.MatchString(m.SHA256) || m.Bytes < 1 {
		return ErrInvalid
	}
	if m.Bytes > m.capacity() {
		return ErrTooLarge
	}
	if _, ok := versioncmp.Semver(m.Version, m.MinimumEngine); !ok {
		return ErrInvalid
	}
	release, ok := utcDate(m.ReleasedAt)
	if !ok || release.After(now.Add(5*time.Minute)) {
		return ErrInvalid
	}
	switch m.Kind {
	case "rules":
		if m.Channel != "baseline" || m.DataAt != "" {
			return ErrInvalid
		}
	case "signatures":
		if m.Channel != "malware-hashes" || m.DataAt != "" {
			return ErrInvalid
		}
	case "software":
		switch m.Channel {
		case "server-linux-amd64", "agent-linux-amd64", "server-linux-arm64", "agent-linux-arm64":
		default:
			return ErrInvalid
		}
		if m.DataAt != "" {
			return ErrInvalid
		}
	case "advisory":
		data, ok := utcDate(m.DataAt)
		_, supported := advisories.Lookup(m.Channel)
		if !ok || data.After(release) || !supported {
			return ErrInvalid
		}
	default:
		return ErrInvalid
	}
	return nil
}

type Package struct {
	Manifest    Manifest
	header      []byte
	rawManifest []byte
	file        *os.File
}

func (p *Package) Payload() io.Reader {
	return io.NewSectionReader(p.file, 0, p.Manifest.Bytes)
}

func (p *Package) Envelope() io.Reader {
	return io.MultiReader(bytes.NewReader(p.header), p.Payload())
}

func (p *Package) ManifestHash() []byte {
	sum := sha256.Sum256(p.rawManifest)
	return sum[:]
}

func (p *Package) Close() {
	_ = p.file.Close()
	_ = os.Remove(p.file.Name())
}

type contextReader struct {
	ctx context.Context
	io.Reader
}

func (r contextReader) Read(b []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.Reader.Read(b)
}

func signable(manifest []byte) []byte {
	return append([]byte("HeemalScan/update-package/v1\x00"), manifest...)
}

func Read(ctx context.Context, input io.Reader, keys map[string]ed25519.PublicKey, engine string, now time.Time) (*Package, error) {
	reader := contextReader{ctx, input}
	var head [len(Magic) + 4]byte
	if _, err := io.ReadFull(reader, head[:]); err != nil || string(head[:len(Magic)]) != Magic {
		return nil, ErrInvalid
	}
	length := binary.BigEndian.Uint32(head[len(Magic):])
	if length < 1 || length > maxManifest {
		return nil, ErrInvalid
	}
	raw := make([]byte, length)
	var sig [ed25519.SignatureSize]byte
	if _, err := io.ReadFull(reader, raw); err != nil {
		return nil, ErrInvalid
	}
	if _, err := io.ReadFull(reader, sig[:]); err != nil {
		return nil, ErrInvalid
	}
	var m Manifest
	if json.Unmarshal(raw, &m) != nil {
		return nil, ErrInvalid
	}
	canonical, err := json.Marshal(m)
	if err != nil || !bytes.Equal(canonical, raw) {
		return nil, ErrInvalid
	}
	key := keys[m.KeyID]
	if len(key) != ed25519.PublicKeySize || !ed25519.Verify(key, signable(raw), sig[:]) {
		return nil, ErrUntrusted
	}
	if err = m.validate(now); err != nil {
		return nil, err
	}
	if order, ok := versioncmp.Semver(engine, m.MinimumEngine); !ok || order < 0 {
		return nil, ErrIncompatible
	}
	f, digest, size, err := stage(ctx, reader, m.Bytes)
	if err != nil {
		return nil, err
	}
	p := &Package{Manifest: m, header: append(append(head[:], raw...), sig[:]...), rawManifest: raw, file: f}
	if digest != m.SHA256 || size != m.Bytes {
		p.Close()
		return nil, ErrUntrusted
	}
	if err = validatePayload(m, f); err != nil {
		p.Close()
		return nil, err
	}
	return p, nil
}

func Write(ctx context.Context, output io.Writer, input io.Reader, m Manifest, key ed25519.PrivateKey, now time.Time) error {
	if len(key) != ed25519.PrivateKeySize {
		return ErrInvalid
	}
	f, digest, size, err := stage(ctx, input, m.capacity())
	if err != nil {
		return err
	}
	defer func() { _ = f.Close(); _ = os.Remove(f.Name()) }()
	m.Schema, m.Bytes, m.SHA256 = 1, size, digest
	if err = m.validate(now); err != nil {
		return err
	}
	if err = validatePayload(m, f); err != nil {
		return err
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return err
	}
	sig := ed25519.Sign(key, signable(raw))
	header := binary.BigEndian.AppendUint32([]byte(Magic), uint32(len(raw)))
	if _, err = output.Write(append(append(header, raw...), sig...)); err != nil {
		return err
	}
	_, err = io.Copy(output, contextReader{ctx, io.NewSectionReader(f, 0, size)})
	return err
}

func stage(ctx context.Context, input io.Reader, limit int64) (*os.File, string, int64, error) {
	file, err := os.CreateTemp("", "heemalscan-update-*")
	if err != nil {
		return nil, "", 0, err
	}
	digest := sha256.New()
	n, err := io.Copy(io.MultiWriter(file, digest), io.LimitReader(contextReader{ctx, input}, limit+1))
	if err == nil && n > limit {
		err = ErrTooLarge
	}
	if err != nil {
		_ = file.Close()
		_ = os.Remove(file.Name())
		return nil, "", 0, err
	}
	return file, hex.EncodeToString(digest.Sum(nil)), n, nil
}

func validatePayload(m Manifest, payload io.ReaderAt) error {
	switch m.Kind {
	case "rules":
		raw, err := io.ReadAll(io.NewSectionReader(payload, 0, m.Bytes))
		if err != nil {
			return err
		}
		engine, err := detect.Compile(raw)
		if err != nil || engine.Version() != m.Version {
			return ErrInvalid
		}
	case "signatures":
		set, err := detect.ParseSignatures(io.NewSectionReader(payload, 0, m.Bytes))
		if err != nil || set.Version() != m.Version {
			return ErrInvalid
		}
	case "advisory":
		var magic [4]byte
		if _, err := payload.ReadAt(magic[:], 0); err != nil || string(magic[:]) != "PK\x03\x04" {
			return ErrInvalid
		}
	case "software":
		return validateDeb(payload, m.Bytes)
	}
	return nil
}

func SeparateKeys(update, licenses map[string]ed25519.PublicKey) bool {
	for id, key := range update {
		if !token.MatchString(id) || len(key) != ed25519.PublicKeySize {
			return false
		}
		for _, license := range licenses {
			if key.Equal(license) {
				return false
			}
		}
	}
	return true
}
