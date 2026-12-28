package sigcatalog

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/herayafpm/heemalscan/internal/detect"
)

const (
	// AprensecFeedURL adalah CSV hash malware gratis berlisensi CC0-1.0 dari Aprensec.
	// Header CSV memuat keluarga malware sehingga kode keluarga dapat dipertahankan.
	AprensecFeedURL = "https://www.aprensec.com/feeds/hashes/malware/aprensec-malware.csv"
	// AprensecLicense adalah lisensi data hash Aprensec menurut halaman feed dan metadata JSON-LD.
	AprensecLicense = "CC0-1.0"
	feedMaxBytes    = 64 << 20
)

var aprensecHeader = []string{
	"sha256", "sha1", "md5", "family", "file_type", "research", "clamav", "yara", "first_seen", "listed",
}

// FeedInfo mencatat asal dan ringkasan feed yang diunduh untuk komentar registri.
type FeedInfo struct {
	URL       string `json:"url"`
	License   string `json:"license"`
	SHA256    string `json:"sha256"`
	Entries   int    `json:"entries"`
	ListedMax string `json:"listed_max,omitempty"`
}

// FeedNote menyusun catatan provenance satu baris untuk registri.
func FeedNote(info FeedInfo) string {
	note := fmt.Sprintf("aprensec %s %s sha256=%s entri=%d", info.License, info.URL, info.SHA256, info.Entries)
	if info.ListedMax != "" {
		note += " terbaru=" + info.ListedMax
	}
	if len(note) > 480 {
		note = fmt.Sprintf("aprensec %s sha256=%s entri=%d", info.License, info.SHA256, info.Entries)
	}
	return note
}

// FetchAprensec mengunduh CSV hash malware Aprensec melalui HTTPS dan mengubah setiap baris
// menjadi entri registri dengan klasifikasi dari template. Template harus mengisi Category,
// Severity, dan Source; SHA256 dan Family diisi dari feed.
func FetchAprensec(ctx context.Context, client *http.Client, rawURL string, template Entry) ([]Entry, FeedInfo, error) {
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" {
		return nil, FeedInfo{}, fmt.Errorf("%w: URL feed harus HTTPS", ErrInvalid)
	}
	if client == nil {
		client = &http.Client{Timeout: 2 * time.Minute}
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, parsed.String(), nil)
	if err != nil {
		return nil, FeedInfo{}, err
	}
	request.Header.Set("Accept", "text/csv")
	request.Header.Set("User-Agent", "heemalscan-update-package")
	response, err := client.Do(request)
	if err != nil {
		return nil, FeedInfo{}, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, FeedInfo{}, fmt.Errorf("%w: feed mengembalikan status %d", ErrInvalid, response.StatusCode)
	}
	if response.Request == nil || response.Request.URL == nil || response.Request.URL.Scheme != "https" {
		return nil, FeedInfo{}, fmt.Errorf("%w: pengalihan feed keluar dari HTTPS", ErrInvalid)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, feedMaxBytes+1))
	if err != nil {
		return nil, FeedInfo{}, err
	}
	if len(body) > feedMaxBytes {
		return nil, FeedInfo{}, fmt.Errorf("%w: feed terlalu besar", ErrInvalid)
	}
	entries, info, err := ParseAprensecCSV(bytes.NewReader(body), template)
	if err != nil {
		return nil, FeedInfo{}, err
	}
	digest := sha256.Sum256(body)
	info.URL = response.Request.URL.String()
	info.SHA256 = hex.EncodeToString(digest[:])
	return entries, info, nil
}

// ParseAprensecCSV memvalidasi format CSV Aprensec lalu membangun entri registri. Hash ganda,
// hash tidak valid, header tak dikenal, dan baris rusak ditolak agar data tidak diam-diam
// berubah atau terpotong.
func ParseAprensecCSV(input io.Reader, template Entry) ([]Entry, FeedInfo, error) {
	if !slices.Contains(categories, template.Category) ||
		!slices.Contains(severities, template.Severity) ||
		!codePattern.MatchString(template.Source) {
		return nil, FeedInfo{}, ErrInvalid
	}
	body, err := io.ReadAll(io.LimitReader(input, feedMaxBytes+1))
	if err != nil {
		return nil, FeedInfo{}, err
	}
	if len(body) > feedMaxBytes {
		return nil, FeedInfo{}, fmt.Errorf("%w: feed terlalu besar", ErrInvalid)
	}
	body = bytes.TrimPrefix(body, []byte("\xef\xbb\xbf"))
	reader := csv.NewReader(bytes.NewReader(body))
	header, err := reader.Read()
	if err != nil || !slices.Equal(header, aprensecHeader) {
		return nil, FeedInfo{}, fmt.Errorf("%w: header CSV Aprensec tidak dikenal", ErrInvalid)
	}
	var entries []Entry
	seen := make(map[string]bool)
	newest := ""
	for line := 2; ; line++ {
		record, err := reader.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, FeedInfo{}, fmt.Errorf("%w: baris %d: %v", ErrInvalid, line, err)
		}
		if len(record) != len(aprensecHeader) {
			return nil, FeedInfo{}, fmt.Errorf("%w: baris %d jumlah kolom salah", ErrInvalid, line)
		}
		hash := record[0]
		if !shaPattern.MatchString(hash) {
			return nil, FeedInfo{}, fmt.Errorf("%w: baris %d hash SHA-256 tidak valid", ErrInvalid, line)
		}
		if seen[hash] {
			return nil, FeedInfo{}, fmt.Errorf("%w: baris %d hash ganda", ErrInvalid, line)
		}
		if len(entries) >= detect.MaxSignatures {
			return nil, FeedInfo{}, fmt.Errorf("%w: feed melebihi %d entri", ErrInvalid, detect.MaxSignatures)
		}
		entry := Entry{
			SHA256:   hash,
			Category: template.Category,
			Severity: template.Severity,
			Family:   familyCode(template.Source, record[3]),
			Source:   template.Source,
		}
		if !entry.valid() {
			return nil, FeedInfo{}, fmt.Errorf("%w: baris %d klasifikasi tidak valid", ErrInvalid, line)
		}
		if listed := strings.TrimSpace(record[9]); validListed(listed) && listed > newest {
			newest = listed
		}
		seen[hash] = true
		entries = append(entries, entry)
	}
	if len(entries) == 0 {
		return nil, FeedInfo{}, fmt.Errorf("%w: feed kosong", ErrInvalid)
	}
	return entries, FeedInfo{License: AprensecLicense, Entries: len(entries), ListedMax: newest}, nil
}

func validListed(value string) bool {
	if len(value) != 10 || value[4] != '-' || value[7] != '-' {
		return false
	}
	_, err := time.Parse("2006-01-02", value)
	return err == nil
}

// familyCode membentuk kode keluarga dari nama keluarga feed. Nama keluarga yang sama dapat
// berbeda kapitalisasi atau tanda baca, sehingga dinormalisasi ke huruf kecil dan tanda hubung.
func familyCode(source, family string) string {
	prefix := source + "."
	room := 64 - len(prefix)
	if room < 1 {
		return source
	}
	slug := slugify(family)
	if slug == "" {
		slug = "unknown"
	}
	if len(slug) > room {
		slug = strings.TrimRight(slug[:room], "-")
	}
	if slug == "" {
		slug = "unknown"
	}
	return prefix + slug
}

func slugify(value string) string {
	var out strings.Builder
	pendingDash := false
	for _, char := range strings.ToLower(value) {
		if (char >= 'a' && char <= 'z') || (char >= '0' && char <= '9') {
			if pendingDash && out.Len() > 0 {
				out.WriteByte('-')
			}
			pendingDash = false
			out.WriteRune(char)
		} else {
			pendingDash = true
		}
	}
	return out.String()
}
