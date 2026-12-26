package agentlink

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"
)

func TestNewIDAndContractHelpers(t *testing.T) {
	seen := map[string]bool{}
	for range 100 {
		id := NewID()
		if !IDPattern.MatchString(id) {
			t.Fatalf("NewID() = %q, not a valid identifier", id)
		}
		if len(id) != 36 || id[14] != '4' || !strings.ContainsRune("89ab", rune(id[19])) {
			t.Fatalf("NewID() = %q is not a version 4 UUID", id)
		}
		if seen[id] {
			t.Fatalf("NewID() returned duplicate %q", id)
		}
		seen[id] = true
	}
	for _, profile := range []string{"quick", "full"} {
		if !ValidProfile(profile) {
			t.Errorf("ValidProfile(%q) = false", profile)
		}
	}
	for _, profile := range []string{"", "Quick", "fast"} {
		if ValidProfile(profile) {
			t.Errorf("ValidProfile(%q) = true", profile)
		}
	}
	for _, status := range []string{"completed", "partial", "failed", "canceled"} {
		if !Terminal(status) {
			t.Errorf("Terminal(%q) = false", status)
		}
	}
	for _, status := range []string{"", "queued", "running", "Completed"} {
		if Terminal(status) {
			t.Errorf("Terminal(%q) = true", status)
		}
	}
}

func TestPEMHelpers(t *testing.T) {
	payload := []byte{0x01, 0x02, 0x03}
	encoded := PEM("CERTIFICATE", payload)
	if got, err := ParsePEM(encoded, "CERTIFICATE"); err != nil || string(got) != string(payload) {
		t.Fatalf("ParsePEM() = %x, %v", got, err)
	}
	if got, err := ParsePEM("  "+encoded+"\r\n", "CERTIFICATE"); err != nil || string(got) != string(payload) {
		t.Fatalf("ParsePEM(trimmed) = %x, %v", got, err)
	}
	if _, err := ParsePEM(encoded, "PRIVATE KEY"); err == nil {
		t.Fatal("ParsePEM accepted wrong kind")
	}
	if _, err := ParsePEM(encoded+encoded, "CERTIFICATE"); err == nil {
		t.Fatal("ParsePEM accepted trailing block")
	}
	block := &pem.Block{Type: "CERTIFICATE", Headers: map[string]string{"X-Test": "1"}, Bytes: payload}
	withHeaders := string(pem.EncodeToMemory(block))
	if _, err := ParsePEM(withHeaders, "CERTIFICATE"); err == nil {
		t.Fatal("ParsePEM accepted PEM headers")
	}
	if _, err := ParsePEM("not pem", "CERTIFICATE"); err == nil {
		t.Fatal("ParsePEM accepted garbage")
	}
}

func TestCSRKeyAndCertificateRoundTrip(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := CSR(private)
	if err != nil {
		t.Fatal(err)
	}
	parsedPublic, err := ParseCSR(csr)
	if err != nil {
		t.Fatalf("ParseCSR() error = %v", err)
	}
	if !parsedPublic.Equal(public) {
		t.Fatal("ParseCSR() returned a different public key")
	}
	privateDER, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := PEM("PRIVATE KEY", privateDER)
	parsedPrivate, err := ParseKey(keyPEM)
	if err != nil {
		t.Fatalf("ParseKey() error = %v", err)
	}
	if !parsedPrivate.Equal(private) {
		t.Fatal("ParseKey() returned a different private key")
	}
	if _, err := ParseKey(PEM("CERTIFICATE", privateDER)); err == nil {
		t.Fatal("ParseKey accepted certificate PEM")
	}
	if _, err := ParseKey("invalid"); err == nil {
		t.Fatal("ParseKey accepted invalid PEM")
	}

	ecdsaKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecdsaDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "agent"}}, ecdsaKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseCSR(PEM("CERTIFICATE REQUEST", ecdsaDER)); err == nil {
		t.Fatal("ParseCSR accepted non-Ed25519 CSR")
	}
	if _, err := ParseCSR(PEM("CERTIFICATE REQUEST", []byte("broken"))); err == nil {
		t.Fatal("ParseCSR accepted malformed CSR")
	}

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
	}
	certDER, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := PEM("CERTIFICATE", certDER)
	parsedCert, err := ParseCertificate(certPEM)
	if err != nil {
		t.Fatalf("ParseCertificate() error = %v", err)
	}
	if parsedCert.Subject.CommonName != "test" {
		t.Fatalf("ParseCertificate() subject = %q", parsedCert.Subject.CommonName)
	}
	if _, err := ParseCertificate(PEM("PRIVATE KEY", certDER)); err == nil {
		t.Fatal("ParseCertificate accepted wrong PEM kind")
	}
}
