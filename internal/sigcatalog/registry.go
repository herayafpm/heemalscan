// Package sigcatalog mengelola registri sumber hash di sisi penerbit dan menyusun katalog HSSIG1.
//
// Registri tidak dikirim ke pelanggan. Satu registri mewakili satu sumber, misalnya hash dari
// kasus yang diverifikasi sendiri atau dari langganan komersial, sehingga hak pakai dan asal
// setiap hash tetap dapat dilacak. Katalog yang dikirim hanya memuat hash dan klasifikasinya.
package sigcatalog

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/herayafpm/heemalscan/internal/detect"
)

const (
	RegistryMagic   = "HSREG1"
	maxRegistryLine = 512
)

var (
	ErrInvalid  = errors.New("registri signature tidak valid")
	ErrConflict = errors.New("hash sudah tercatat dengan klasifikasi berbeda")
	shaPattern  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	codePattern = regexp.MustCompile(`^[a-z][a-z0-9_.-]{0,63}$`)
	categories  = []string{"malware", "backdoor"}
	severities  = []string{"high", "critical"}
)

// Entry adalah satu hash beserta klasifikasi dan kode sumbernya.
type Entry struct {
	SHA256   string
	Category string
	Severity string
	Family   string
	Source   string
}

func (e Entry) valid() bool {
	return shaPattern.MatchString(e.SHA256) && slices.Contains(categories, e.Category) &&
		slices.Contains(severities, e.Severity) && codePattern.MatchString(e.Family) && codePattern.MatchString(e.Source)
}

func (e Entry) sameClassification(other Entry) bool {
	return e.Category == other.Category && e.Severity == other.Severity && e.Family == other.Family
}

func (e Entry) line() string {
	return strings.Join([]string{e.SHA256, e.Category, e.Severity, e.Family, e.Source}, " ")
}

// ReadRegistry membaca registri: baris pertama `HSREG1`, lalu satu entri per baris
// `sha256 kategori severity keluarga sumber`. Baris kosong dan komentar `#` diizinkan.
func ReadRegistry(input io.Reader) ([]Entry, error) {
	scanner := bufio.NewScanner(input)
	scanner.Buffer(make([]byte, 0, maxRegistryLine+2), maxRegistryLine+2)
	if !scanner.Scan() || scanner.Text() != RegistryMagic {
		return nil, ErrInvalid
	}
	var entries []Entry
	seen := make(map[string]bool)
	for number := 2; scanner.Scan(); number++ {
		line := scanner.Text()
		if !utf8.ValidString(line) || strings.ContainsAny(line, "\r\t\x00") {
			return nil, fmt.Errorf("%w: baris %d", ErrInvalid, number)
		}
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Split(line, " ")
		if len(fields) != 5 {
			return nil, fmt.Errorf("%w: baris %d", ErrInvalid, number)
		}
		entry := Entry{SHA256: fields[0], Category: fields[1], Severity: fields[2], Family: fields[3], Source: fields[4]}
		if !entry.valid() {
			return nil, fmt.Errorf("%w: baris %d", ErrInvalid, number)
		}
		if seen[entry.SHA256] {
			return nil, fmt.Errorf("%w: hash ganda pada baris %d", ErrInvalid, number)
		}
		seen[entry.SHA256] = true
		entries = append(entries, entry)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	return entries, nil
}

// HashFile menghitung SHA-256 seluruh isi berkas biasa tanpa mengeksekusinya.
func HashFile(path string) (string, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("%s bukan berkas biasa", path)
	}
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	digest := sha256.New()
	if _, err := io.Copy(digest, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(digest.Sum(nil)), nil
}

// Add menambahkan entri ke registri dan membuat registri bila belum ada. Hash yang sudah
// tercatat dengan klasifikasi sama dilewati; klasifikasi berbeda ditolak tanpa mengubah berkas.
// Catatan opsional ditulis sebagai komentar di atas entri baru.
func Add(path string, note string, entries []Entry) (int, error) {
	if strings.ContainsAny(note, "\r\n\t\x00") || !utf8.ValidString(note) {
		return 0, ErrInvalid
	}
	var existing []Entry
	var original []byte
	raw, err := os.ReadFile(path)
	switch {
	case err == nil:
		original = raw
		if existing, err = ReadRegistry(bytes.NewReader(raw)); err != nil {
			return 0, err
		}
	case errors.Is(err, os.ErrNotExist):
		original = []byte(RegistryMagic + "\n")
	default:
		return 0, err
	}
	known := make(map[string]Entry, len(existing))
	for _, entry := range existing {
		known[entry.SHA256] = entry
	}
	var lines []string
	for _, entry := range entries {
		if !entry.valid() {
			return 0, ErrInvalid
		}
		if prior, ok := known[entry.SHA256]; ok {
			if !prior.sameClassification(entry) || prior.Source != entry.Source {
				return 0, fmt.Errorf("%w: %s", ErrConflict, entry.SHA256)
			}
			continue
		}
		known[entry.SHA256] = entry
		lines = append(lines, entry.line())
	}
	if len(lines) == 0 {
		return 0, nil
	}
	var out bytes.Buffer
	out.Write(original)
	if len(original) > 0 && original[len(original)-1] != '\n' {
		out.WriteByte('\n')
	}
	if note != "" {
		out.WriteString("# " + note + "\n")
	}
	for _, line := range lines {
		out.WriteString(line + "\n")
	}
	return len(lines), writeAtomic(path, out.Bytes())
}

// Summary merangkum hasil penggabungan registri.
type Summary struct {
	Entries    int            `json:"entries"`
	BySource   map[string]int `json:"by_source"`
	Overridden int            `json:"overridden"`
	Examples   []string       `json:"overridden_examples,omitempty"`
}

// Build menggabungkan registri menurut urutan prioritas: registri yang disebut lebih dulu
// menang ketika hash yang sama diklasifikasikan berbeda. Katalog divalidasi dengan parser engine.
func Build(version string, registries ...[]Entry) ([]byte, Summary, error) {
	summary := Summary{BySource: map[string]int{}}
	chosen := make(map[string]Entry)
	for _, registry := range registries {
		for _, entry := range registry {
			if !entry.valid() {
				return nil, summary, ErrInvalid
			}
			if prior, ok := chosen[entry.SHA256]; ok {
				if !prior.sameClassification(entry) {
					summary.Overridden++
					if len(summary.Examples) < 10 {
						summary.Examples = append(summary.Examples, entry.SHA256+" "+entry.Source+"->"+prior.Source)
					}
				}
				continue
			}
			chosen[entry.SHA256] = entry
		}
	}
	if len(chosen) == 0 {
		return nil, summary, fmt.Errorf("%w: tidak ada entri", ErrInvalid)
	}
	hashes := make([]string, 0, len(chosen))
	for hash := range chosen {
		hashes = append(hashes, hash)
	}
	slices.Sort(hashes)
	var out bytes.Buffer
	out.WriteString("HSSIG1 " + version + "\n")
	for _, hash := range hashes {
		entry := chosen[hash]
		summary.BySource[entry.Source]++
		out.WriteString(strings.Join([]string{hash, entry.Category, entry.Severity, entry.Family}, " ") + "\n")
	}
	summary.Entries = len(hashes)
	set, err := detect.ParseSignatures(bytes.NewReader(out.Bytes()))
	if err != nil || set.Version() != version {
		return nil, summary, fmt.Errorf("%w: katalog hasil tidak lolos validasi engine", ErrInvalid)
	}
	return out.Bytes(), summary, nil
}

func writeAtomic(path string, data []byte) error {
	temporary := filepath.Join(filepath.Dir(path), "."+filepath.Base(path)+"-"+rand.Text())
	file, err := os.OpenFile(temporary, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer os.Remove(temporary)
	if _, err = file.Write(data); err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(temporary, path)
}
