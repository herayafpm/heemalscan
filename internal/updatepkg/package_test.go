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
	"fmt"
	"io"
	"testing"
	"time"
)

func TestPackageRejectsTamperingAndIncompatibleEngine(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	one, sign, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	two, rotated, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	keys := map[string]ed25519.PublicKey{"one": one, "two": two}
	if SeparateKeys(keys, map[string]ed25519.PublicKey{"renamed": two}) {
		t.Fatal("update key reused as a license key")
	}
	rules := []byte(fmt.Sprintf(`{"schema_version":1,"version":"2.0.0","rules":[{"id":"fixture","kind":"sha256","category":"diagnostic",
		"severity":"low","confidence":"low","action":"review","evidence":"fixture","sha256":"%064x"}]}`, 0))
	base := Manifest{Kind: "rules", Channel: "baseline", Version: "2.0.0", MinimumEngine: "0.1.0-dev", Serial: 1,
		ReleasedAt: now.Add(-time.Hour).Format(time.RFC3339), Provenance: "test/fixture", KeyID: "one"}
	var archive bytes.Buffer
	if err := Write(ctx, &archive, bytes.NewReader(rules), base, sign, now); err != nil {
		t.Fatal(err)
	}
	pkg, err := Read(ctx, bytes.NewReader(archive.Bytes()), keys, "0.1.0-dev", now)
	if err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(pkg.Payload())
	pkg.Close()
	if err != nil || !bytes.Equal(data, rules) {
		t.Fatal("payload did not survive signed roundtrip")
	}
	tampered := bytes.Clone(archive.Bytes())
	tampered[len(tampered)-1] ^= 1
	trailing := append(bytes.Clone(archive.Bytes()), 'x')
	for _, test := range []struct {
		name   string
		data   []byte
		keys   map[string]ed25519.PublicKey
		engine string
		want   error
	}{
		{"tampered", tampered, keys, "0.1.0-dev", ErrUntrusted},
		{"trailing", trailing, keys, "0.1.0-dev", ErrTooLarge},
		{"older engine", archive.Bytes(), keys, "0.0.9", ErrIncompatible},
		{"untrusted key", archive.Bytes(), map[string]ed25519.PublicKey{"two": two}, "0.1.0", ErrUntrusted},
	} {
		t.Run(test.name, func(t *testing.T) {
			p, err := Read(ctx, bytes.NewReader(test.data), test.keys, test.engine, now)
			if p != nil {
				p.Close()
			}
			if !errors.Is(err, test.want) {
				t.Fatalf("got %v, want %v", err, test.want)
			}
		})
	}
	base.KeyID = "two"
	archive.Reset()
	if err := Write(ctx, &archive, bytes.NewReader(rules), base, rotated, now); err != nil {
		t.Fatal(err)
	}
	pkg, err = Read(ctx, bytes.NewReader(archive.Bytes()), keys, "0.1.0", now)
	if err != nil {
		t.Fatal(err)
	}
	pkg.Close()

	// Even a trusted publisher cannot put arbitrary executable content in a rule package.
	invalid := []byte("arbitrary text")
	sum := sha256.Sum256(invalid)
	base.Schema, base.Bytes, base.SHA256 = 1, int64(len(invalid)), hex.EncodeToString(sum[:])
	raw, err := json.Marshal(base)
	if err != nil {
		t.Fatal(err)
	}
	frame := binary.BigEndian.AppendUint32([]byte(Magic), uint32(len(raw)))
	frame = append(frame, raw...)
	frame = append(frame, ed25519.Sign(rotated, signable(raw))...)
	frame = append(frame, invalid...)
	if _, err = Read(ctx, bytes.NewReader(frame), keys, "0.1.0", now); !errors.Is(err, ErrInvalid) {
		t.Fatalf("unexpected invalid rules result: %v", err)
	}
}

func TestSignaturePackageRoundtripAndValidation(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	public, sign, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	keys := map[string]ed25519.PublicKey{"one": public}
	catalog := []byte("HSSIG1 2026.11.30\n" + fmt.Sprintf("%064x", 7) + " malware high fixture.family\n")
	base := Manifest{Kind: "signatures", Channel: "malware-hashes", Version: "2026.11.30", MinimumEngine: "0.1.0-dev",
		Serial: 1, ReleasedAt: now.Add(-time.Hour).Format(time.RFC3339), Provenance: "test/fixture", KeyID: "one"}
	if base.Feature() != "paid_rules" {
		t.Fatal("katalog signature harus mengikuti fitur lisensi aturan")
	}
	var archive bytes.Buffer
	if err := Write(ctx, &archive, bytes.NewReader(catalog), base, sign, now); err != nil {
		t.Fatal(err)
	}
	pkg, err := Read(ctx, bytes.NewReader(archive.Bytes()), keys, "0.1.0-dev", now)
	if err != nil {
		t.Fatal(err)
	}
	pkg.Close()
	for name, mutate := range map[string]func(*Manifest, *[]byte){
		"kanal salah":      func(m *Manifest, _ *[]byte) { m.Channel = "baseline" },
		"versi tidak sama": func(m *Manifest, _ *[]byte) { m.Version = "2026.12.01" },
		"payload rusak":    func(_ *Manifest, p *[]byte) { *p = []byte("HSSIG1 2026.11.30\nbukan-hash malware high x\n") },
		"hash ganda": func(_ *Manifest, p *[]byte) {
			line := fmt.Sprintf("%064x", 7) + " malware high fixture.family\n"
			*p = []byte("HSSIG1 2026.11.30\n" + line + line)
		},
	} {
		manifest, payload := base, bytes.Clone(catalog)
		mutate(&manifest, &payload)
		var out bytes.Buffer
		err := Write(ctx, &out, bytes.NewReader(payload), manifest, sign, now)
		if err == nil {
			p, readErr := Read(ctx, bytes.NewReader(out.Bytes()), keys, "0.1.0-dev", now)
			if p != nil {
				p.Close()
			}
			err = readErr
		}
		if err == nil {
			t.Errorf("%s: paket signature tidak valid diterima", name)
		}
	}
}
