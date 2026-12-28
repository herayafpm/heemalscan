package agents

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/herayafpm/heemalscan/internal/agentlink"
)

const (
	caCertificateFile = "ca.crt"
	caKeyFile         = "ca.key"
	installationFile  = "installation.key"
)

type Authority struct {
	certificate  *x509.Certificate
	key          ed25519.PrivateKey
	installation ed25519.PublicKey
}

func GeneratePKI(directory string) error {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	_, identity, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	now := time.Now()
	root := &x509.Certificate{
		Subject:   pkix.Name{CommonName: "HeemalScan Agent CA"},
		NotBefore: now.Add(-5 * time.Minute), NotAfter: now.AddDate(5, 0, 0),
		BasicConstraintsValid: true, IsCA: true, MaxPathLenZero: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, root, root, key.Public(), key)
	if err != nil {
		return err
	}
	caKey, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	installKey, err := x509.MarshalPKCS8PrivateKey(identity)
	if err != nil {
		return err
	}
	if err := os.Mkdir(directory, 0700); err != nil {
		return err
	}
	files := []struct {
		name, kind string
		der        []byte
	}{
		{caCertificateFile, "CERTIFICATE", der},
		{caKeyFile, "PRIVATE KEY", caKey},
		{installationFile, "PRIVATE KEY", installKey},
	}
	for _, file := range files {
		if err := os.WriteFile(filepath.Join(directory, file.name), []byte(agentlink.PEM(file.kind, file.der)), 0600); err != nil {
			return err
		}
	}
	return nil
}

func LoadAuthority(directory string) (*Authority, error) {
	public, err := os.ReadFile(filepath.Join(directory, caCertificateFile))
	if err != nil {
		return nil, err
	}
	ca, err := agentlink.ParseCertificate(string(public))
	if err != nil {
		return nil, err
	}
	key, err := loadPrivate(filepath.Join(directory, caKeyFile))
	if err != nil {
		return nil, err
	}
	identity, err := InstallationPublicKey(directory)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	if !ca.IsCA || !ca.BasicConstraintsValid || ca.KeyUsage&x509.KeyUsageCertSign == 0 ||
		!key.Public().(ed25519.PublicKey).Equal(ca.PublicKey) || ca.CheckSignatureFrom(ca) != nil ||
		now.Before(ca.NotBefore) || !now.Before(ca.NotAfter) {
		return nil, errors.New("CA agent tidak valid atau kedaluwarsa")
	}
	return &Authority{certificate: ca, key: key, installation: identity}, nil
}

// InstallationPublicKey is the public half of the same identity recorded in PostgreSQL.
func InstallationPublicKey(directory string) (ed25519.PublicKey, error) {
	identity, err := InstallationSigner(directory)
	if err != nil {
		return nil, err
	}
	defer clear(identity)
	return identity.Public().(ed25519.PublicKey), nil
}

func InstallationSigner(directory string) (ed25519.PrivateKey, error) {
	return loadPrivate(filepath.Join(directory, installationFile))
}

func loadPrivate(path string) (ed25519.PrivateKey, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || (runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0) {
		return nil, errors.New("private key PKI harus berupa file privat")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return agentlink.ParseKey(string(raw))
}

func (a *Authority) ClientRoots() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(a.certificate)
	return pool
}

func (a *Authority) fingerprint() []byte {
	value := sha256.Sum256(a.certificate.Raw)
	return value[:]
}

func (a *Authority) issue(id string, public ed25519.PublicKey, now time.Time) (*x509.Certificate, error) {
	expires := now.Add(30 * 24 * time.Hour)
	if a.certificate.NotAfter.Before(expires) {
		expires = a.certificate.NotAfter
	}
	if !expires.After(now.Add(agentlink.RenewBefore)) {
		return nil, errors.New("masa berlaku CA agent tidak cukup untuk menerbitkan sertifikat")
	}
	leaf := &x509.Certificate{
		Subject:   pkix.Name{CommonName: id},
		NotBefore: now.Add(-time.Minute), NotAfter: expires,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, a.certificate, public, a.key)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

func certificateFingerprint(cert *x509.Certificate) []byte {
	sum := sha256.Sum256(cert.Raw)
	return sum[:]
}

func (a *Authority) envelope(agentID string, cert *x509.Certificate) agentlink.Certificate {
	return agentlink.Certificate{AgentID: agentID, PEM: agentlink.PEM("CERTIFICATE", cert.Raw),
		CA: agentlink.PEM("CERTIFICATE", a.certificate.Raw), ExpiresAt: cert.NotAfter}
}
