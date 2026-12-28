package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/herayafpm/heemalscan/internal/licensing"
	"github.com/herayafpm/heemalscan/internal/licensing/issuer"
)

func TestIssuerRecoversCommittedOutput(t *testing.T) {
	dir := t.TempDir()
	public, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	installation, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	binding, err := licensing.InstallationBinding(installation)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	privatePath := filepath.Join(dir, "seller.key")
	if err = os.WriteFile(privatePath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	registryPath := filepath.Join(dir, "seller.sqlite")
	exists := filepath.Join(dir, "exists.hslicense")
	sentinel := []byte("existing file")
	if err = os.WriteFile(exists, sentinel, 0600); err != nil {
		t.Fatal(err)
	}
	var info bytes.Buffer
	err = run([]string{"issue", "--registry", registryPath, "--private-key", privatePath, "--key-id", "fixture",
		"--customer-id", "fixture-customer", "--binding", binding, "--plan", "trial", "--out", exists}, &info, io.Discard)
	if !errors.Is(err, os.ErrExist) {
		t.Fatalf("existing output should be refused: %v", err)
	}
	data, err := os.ReadFile(exists)
	if err != nil || !bytes.Equal(data, sentinel) {
		t.Fatalf("output modified: %q %v", data, err)
	}
	var event issuer.Event
	if err = json.Unmarshal(info.Bytes(), &event); err != nil || event.Revision != 1 || event.LicenseID == "" {
		t.Fatalf("CLI did not return recoverable metadata: %+v %v", event, err)
	}
	recovered := filepath.Join(dir, "recovered.hslicense")
	if err = run([]string{"export", "--registry", registryPath, "--license-id", event.LicenseID, "--out", recovered}, io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	signed, err := licensing.ReadArtifactFile(recovered)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := licensing.NewVerifier(map[string]ed25519.PublicKey{"fixture": public})
	if err != nil {
		t.Fatal(err)
	}
	check, err := verifier.Verify(signed, installation, time.Now())
	if err != nil || check.Status() != licensing.Active || check.Claims().LicenseID != event.LicenseID {
		t.Fatalf("recovered file failed verification: %v %v", check.Status(), err)
	}
}
