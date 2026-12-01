package detect

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"unicode/utf8"
)

// Katalog signature hash persis dipakai oleh sisi tepercaya (agent dan pusat) setelah worker
// mengembalikan SHA-256 file. Katalog tidak dikirim ke worker, sehingga ukurannya tidak menambah
// biaya per file dan tidak dibatasi 128 aturan milik paket aturan.
const (
	MaxSignatureBytes = 24 * 1024 * 1024
	MaxSignatures     = 250_000
	signatureMagic    = "HSSIG1"
	maxSignatureLine  = 160
	// SignatureRuleID adalah ID aturan pada temuan yang berasal dari katalog.
	SignatureRuleID = "signature.exact-hash"
)

var (
	ErrInvalidSignatures = errors.New("katalog signature tidak valid")
	signatureCategories  = []string{"malware", "backdoor"}
	signatureSeverities  = []string{"high", "critical"}
)

type signature struct {
	family   string
	category string
	severity string
}

// SignatureSet adalah katalog hash SHA-256 yang tidak berubah setelah diparse.
type SignatureSet struct {
	version string
	entries map[[32]byte]signature
}

// ParseSignatures membaca katalog dengan format berikut. Baris pertama `HSSIG1 VERSI`, lalu satu
// baris per signature: `sha256 kategori severity keluarga`. Seluruh isi divalidasi sebelum dipakai.
func ParseSignatures(input io.Reader) (*SignatureSet, error) {
	scanner := bufio.NewScanner(io.LimitReader(input, MaxSignatureBytes+1))
	scanner.Buffer(make([]byte, 0, maxSignatureLine+2), maxSignatureLine+2)
	scanner.Split(splitLF)
	if !scanner.Scan() {
		return nil, ErrInvalidSignatures
	}
	head := strings.Split(scanner.Text(), " ")
	if len(head) != 2 || head[0] != signatureMagic || !versionPattern.MatchString(head[1]) {
		return nil, ErrInvalidSignatures
	}
	set := &SignatureSet{version: head[1], entries: make(map[[32]byte]signature)}
	families := make(map[string]string)
	total := int64(len(scanner.Bytes()) + 1)
	for scanner.Scan() {
		line := scanner.Bytes()
		total += int64(len(line)) + 1
		if total > MaxSignatureBytes || len(set.entries) >= MaxSignatures || !utf8.Valid(line) || bytes.ContainsAny(line, "\r\t\x00") {
			return nil, ErrInvalidSignatures
		}
		fields := strings.Split(string(line), " ")
		if len(fields) != 4 || len(fields[0]) != 64 || !shaPattern.MatchString(fields[0]) ||
			!slices.Contains(signatureCategories, fields[1]) || !slices.Contains(signatureSeverities, fields[2]) ||
			!codePattern.MatchString(fields[3]) {
			return nil, fmt.Errorf("%w: baris %d", ErrInvalidSignatures, len(set.entries)+2)
		}
		var key [32]byte
		if _, err := hex.Decode(key[:], []byte(fields[0])); err != nil {
			return nil, ErrInvalidSignatures
		}
		if _, duplicate := set.entries[key]; duplicate {
			return nil, fmt.Errorf("%w: hash ganda pada baris %d", ErrInvalidSignatures, len(set.entries)+2)
		}
		family, ok := families[fields[3]]
		if !ok {
			family = fields[3]
			families[family] = family
		}
		set.entries[key] = signature{family: family, category: fields[1], severity: fields[2]}
	}
	if scanner.Err() != nil || len(set.entries) == 0 || total > MaxSignatureBytes {
		return nil, ErrInvalidSignatures
	}
	return set, nil
}

// splitLF memotong hanya pada LF agar CR tidak dibuang diam-diam oleh bufio.ScanLines.
func splitLF(data []byte, atEOF bool) (int, []byte, error) {
	if i := bytes.IndexByte(data, '\n'); i >= 0 {
		return i + 1, data[:i], nil
	}
	if atEOF && len(data) > 0 {
		return len(data), data, nil
	}
	return 0, nil, nil
}

func (s *SignatureSet) Version() string { return s.version }
func (s *SignatureSet) Len() int        { return len(s.entries) }

// Match mengembalikan temuan karantina untuk file yang SHA-256-nya persis ada di katalog.
func (s *SignatureSet) Match(digest string) (Finding, bool) {
	if s == nil || len(digest) != 64 {
		return Finding{}, false
	}
	var key [32]byte
	if _, err := hex.Decode(key[:], []byte(digest)); err != nil {
		return Finding{}, false
	}
	entry, ok := s.entries[key]
	if !ok {
		return Finding{}, false
	}
	return Finding{
		RuleID: SignatureRuleID, RuleVersion: s.version, Category: entry.category, Severity: entry.severity, Confidence: "high",
		Action: "quarantine_candidate", Evidence: Evidence{Code: entry.family},
	}, true
}

// Apply menambahkan temuan katalog ke hasil inspeksi bila hash cocok. Temuan ditempatkan paling
// depan dan mengganti temuan terakhir ketika batas laporan sudah penuh.
func (s *SignatureSet) Apply(result *Result, digest string) bool {
	finding, ok := s.Match(digest)
	if !ok || result == nil {
		return false
	}
	for _, existing := range result.Findings {
		if existing.RuleID == SignatureRuleID && existing.Evidence.Member == 0 {
			return true
		}
	}
	result.Findings = slices.Insert(result.Findings, 0, finding)
	if len(result.Findings) > MaxFindings {
		result.Findings = result.Findings[:MaxFindings]
		result.Truncated = true
		if result.Status == "analyzed" {
			result.Status = "partial"
		}
		if !slices.Contains(result.Reasons, "finding_limit") {
			result.Reasons = append(result.Reasons, "finding_limit")
		}
	}
	return true
}
