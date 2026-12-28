package agentclient

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/herayafpm/heemalscan/internal/detect"
	"github.com/herayafpm/heemalscan/internal/filepipe"
	"github.com/herayafpm/heemalscan/internal/updatepkg"
)

func signedCatalog(t *testing.T, key ed25519.PrivateKey, version string, serial int64, hashes ...string) []byte {
	t.Helper()
	var payload bytes.Buffer
	payload.WriteString("HSSIG1 " + version + "\n")
	for _, hash := range hashes {
		payload.WriteString(hash + " malware high fixture.family\n")
	}
	m := updatepkg.Manifest{Kind: "signatures", Channel: "malware-hashes", Version: version, Serial: serial, MinimumEngine: "0.1.0-dev",
		ReleasedAt: time.Now().UTC().Add(-time.Minute).Truncate(time.Second).Format(time.RFC3339), Provenance: "fixture/agent", KeyID: "update"}
	var out bytes.Buffer
	if err := updatepkg.Write(context.Background(), &out, &payload, m, key, time.Now()); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func TestLocalSignatureCatalogIsVerifiedAndCached(t *testing.T) {
	ctx := context.Background()
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "identity")
	store, err := OpenStore(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	spool, err := store.OpenSpool(ctx, "11111111-1111-4111-8111-111111111111")
	if err != nil {
		t.Fatal(err)
	}
	defer spool.Close()
	state := State{UpdateKeys: map[string]ed25519.PublicKey{"update": public}}
	if set, err := spool.signatureSet(ctx, state); err != nil || set != nil {
		t.Fatalf("tanpa katalog lokal seharusnya kosong: %v %v", set, err)
	}
	sum := sha256.Sum256([]byte("fixture malware"))
	known := hex.EncodeToString(sum[:])
	envelope := signedCatalog(t, private, "1.0.0", 1, known)
	if err := spool.writeSignatureEnvelope(envelope); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(filepath.Join(dir, signatureFile))
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("katalog lokal harus privat: %v %v", info, err)
	}
	set, err := spool.signatureSet(ctx, state)
	if err != nil || set == nil || set.Len() != 1 {
		t.Fatalf("katalog lokal tidak terbaca: %v", err)
	}
	if again, _ := spool.signatureSet(ctx, state); again != set {
		t.Fatal("katalog yang sama diurai ulang")
	}
	other, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	rotated := State{UpdateKeys: map[string]ed25519.PublicKey{"update": other}}
	if _, err := spool.signatureSet(ctx, rotated); !errors.Is(err, updatepkg.ErrUnavailable) {
		t.Fatalf("katalog dengan kunci tidak tepercaya diterima: %v", err)
	}
	tampered := bytes.Clone(envelope)
	tampered[len(tampered)-2] ^= 1
	if err := spool.writeSignatureEnvelope(tampered); err != nil {
		t.Fatal(err)
	}
	if _, err := spool.signatureSet(ctx, state); !errors.Is(err, updatepkg.ErrUnavailable) {
		t.Fatalf("katalog rusak diterima: %v", err)
	}
	if err := os.Chmod(filepath.Join(dir, signatureFile), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := spool.signatureSet(ctx, state); err == nil {
		t.Fatal("katalog yang dapat dibaca akun lain diterima")
	}
}

func TestCatalogStalenessForcesReinspection(t *testing.T) {
	sum := sha256.Sum256([]byte("fixture malware"))
	known := hex.EncodeToString(sum[:])
	set, err := detect.ParseSignatures(bytes.NewReader([]byte("HSSIG1 1.0.0\n" + known + " malware high fixture.family\n")))
	if err != nil {
		t.Fatal(err)
	}
	clean := filepipe.Result{Status: "inspected", SHA256: known, Analysis: &detect.Result{Status: "analyzed", RuleSetVersion: "1.1.0"}}
	if !signatureStale(set, clean) {
		t.Fatal("hasil lama tanpa temuan katalog harus diperiksa ulang")
	}
	applySignatures(set, &clean)
	if signatureStale(set, clean) || quarantineRule(clean) != detect.SignatureRuleID {
		t.Fatalf("temuan katalog tidak memenuhi syarat karantina: %+v", clean.Analysis.Findings)
	}
	// Bukti karantina dan laporan ke pusat memakai versi katalog, bukan versi paket aturan.
	if finding, ok := quarantineFinding(clean); !ok || finding.Version(clean.Analysis.RuleSetVersion) != "1.0.0" {
		t.Fatalf("versi bukti karantina salah: %+v", finding)
	}
	report := observationMetadata("file.php", time.Now(), clean)
	if len(report.Findings) != 1 || report.Findings[0].RuleVersion != "1.0.0" || report.Findings[0].RuleID != detect.SignatureRuleID {
		t.Fatalf("laporan temuan katalog salah: %+v", report.Findings)
	}
	if !signatureStale(nil, clean) {
		t.Fatal("temuan katalog yang dicabut harus diperiksa ulang")
	}
	member := filepipe.Result{Status: "inspected", SHA256: known, Analysis: &detect.Result{Status: "analyzed",
		Findings: []detect.Finding{{RuleID: detect.SignatureRuleID, Evidence: detect.Evidence{Member: 2}}}}}
	if !signatureStale(set, member) {
		t.Fatal("temuan anggota arsip tidak mewakili hash file utama")
	}
	if signatureStale(set, filepipe.Result{Status: "failed"}) {
		t.Fatal("hasil tanpa analisis tidak perlu diperiksa ulang")
	}
}
