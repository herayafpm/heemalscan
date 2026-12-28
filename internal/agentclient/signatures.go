package agentclient

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/herayafpm/heemalscan/internal/buildinfo"
	"github.com/herayafpm/heemalscan/internal/detect"
	"github.com/herayafpm/heemalscan/internal/filepipe"
	"github.com/herayafpm/heemalscan/internal/updatepkg"
)

// Katalog signature disimpan sebagai amplop bertanda tangan di direktori identitas, bukan di SQLite,
// agar ukuran katalog tidak menekan kuota antrean dan skema antrean tidak berubah.
const signatureFile = "signatures.hsupdate"

type signatureCache struct {
	mu     sync.Mutex
	digest [32]byte
	set    *detect.SignatureSet
}

func (s *Spool) syncSignatures(ctx context.Context, state State, client *http.Client) error {
	if len(state.UpdateKeys) == 0 || s.root == nil {
		return nil
	}
	if !updatepkg.SeparateKeys(state.UpdateKeys, state.LicenseKeys) {
		return updatepkg.ErrUntrusted
	}
	origin, err := HTTPSOrigin(state.Server)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+"/agent/v1/signatures", nil)
	if err != nil {
		return err
	}
	cached, err := s.readSignatureEnvelope()
	if err != nil {
		return err
	}
	if len(cached) > 0 {
		hash := sha256.Sum256(cached)
		req.Header.Set("If-None-Match", `"`+hex.EncodeToString(hash[:])+`"`)
	}
	res, err := client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	switch res.StatusCode {
	case http.StatusNotModified, http.StatusNotFound:
		return nil
	case http.StatusNoContent:
		// Pusat menonaktifkan katalog: hash yang dicabut tidak boleh terus memicu karantina.
		if err := s.root.Remove(signatureFile); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	case http.StatusOK:
	default:
		return HTTPError{Status: res.StatusCode}
	}
	envelope, err := io.ReadAll(io.LimitReader(res.Body, int64(updatepkg.MaxSignatureEnvelope+1)))
	if err != nil {
		return err
	}
	if len(envelope) > updatepkg.MaxSignatureEnvelope {
		return updatepkg.ErrTooLarge
	}
	now := latestTime(time.Now(), state.LicenseSeenAt)
	p, err := updatepkg.Read(ctx, bytes.NewReader(envelope), state.UpdateKeys, buildinfo.Current().Version, now)
	if err != nil {
		return err
	}
	m := p.Manifest
	p.Close()
	if m.Kind != "signatures" || m.Channel != "malware-hashes" {
		return updatepkg.ErrInvalid
	}
	if !state.AllowsPaidUpdate(m.Feature(), m.Release(), now) {
		// Katalog yang sudah terpasang tetap dipakai; rilis di luar hak lisensi tidak dipasang.
		return nil
	}
	return s.writeSignatureEnvelope(envelope)
}

func (s *Spool) readSignatureEnvelope() ([]byte, error) {
	if s.root == nil {
		return nil, nil
	}
	info, err := s.root.Lstat(signatureFile)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > int64(updatepkg.MaxSignatureEnvelope) {
		return nil, updatepkg.ErrUntrusted
	}
	file, err := s.root.Open(signatureFile)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, int64(updatepkg.MaxSignatureEnvelope+1)))
	if err != nil {
		return nil, err
	}
	if len(raw) > updatepkg.MaxSignatureEnvelope {
		return nil, updatepkg.ErrTooLarge
	}
	return raw, nil
}

func (s *Spool) writeSignatureEnvelope(envelope []byte) error {
	temporary := ".signatures-" + rand.Text()
	file, err := s.root.OpenFile(temporary, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer s.root.Remove(temporary)
	if _, err = file.Write(envelope); err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err := s.root.Rename(temporary, signatureFile); err != nil {
		return err
	}
	dir, err := s.root.Open(".")
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

// signatureSet memverifikasi ulang katalog lokal dengan kunci pembaruan saat ini setiap kali
// dipanggil. Hanya hasil parse yang disimpan per digest amplop agar katalog besar tidak diurai ulang.
func (s *Spool) signatureSet(ctx context.Context, state State) (*detect.SignatureSet, error) {
	raw, err := s.readSignatureEnvelope()
	if err != nil || len(raw) == 0 {
		return nil, err
	}
	if !updatepkg.SeparateKeys(state.UpdateKeys, state.LicenseKeys) {
		return nil, updatepkg.ErrUntrusted
	}
	p, err := updatepkg.Read(ctx, bytes.NewReader(raw), state.UpdateKeys, buildinfo.Current().Version, latestTime(time.Now(), state.LicenseSeenAt))
	if err != nil {
		return nil, updatepkg.ErrUnavailable
	}
	defer p.Close()
	if p.Manifest.Kind != "signatures" || p.Manifest.Channel != "malware-hashes" {
		return nil, updatepkg.ErrUnavailable
	}
	digest := sha256.Sum256(raw)
	s.signatures.mu.Lock()
	defer s.signatures.mu.Unlock()
	if s.signatures.set != nil && s.signatures.digest == digest {
		return s.signatures.set, nil
	}
	set, err := detect.ParseSignatures(p.Payload())
	if err != nil {
		return nil, updatepkg.ErrUnavailable
	}
	s.signatures.digest, s.signatures.set = digest, set
	return set, nil
}

// applySignatures menambahkan temuan katalog pada hasil inspeksi file utama.
func applySignatures(set *detect.SignatureSet, result *filepipe.Result) {
	if result.Analysis != nil && result.SHA256 != "" {
		set.Apply(result.Analysis, result.SHA256)
	}
}

// signatureStale menandai hasil tersimpan yang tidak lagi sesuai katalog aktif: hash baru masuk
// katalog, atau hash sudah dicabut sementara hasil lama masih memuat temuan katalog.
func signatureStale(set *detect.SignatureSet, result filepipe.Result) bool {
	if result.Analysis == nil || result.SHA256 == "" {
		return false
	}
	_, listed := set.Match(result.SHA256)
	recorded := false
	for _, finding := range result.Analysis.Findings {
		if finding.RuleID == detect.SignatureRuleID && finding.Evidence.Member == 0 {
			recorded = true
		}
	}
	return listed != recorded
}
