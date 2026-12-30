// Package notify mengirim notifikasi keluar (webhook HTTPS dan email SMTP) untuk peristiwa
// keamanan yang sudah tersimpan di PostgreSQL. Peristiwa ditemukan ulang dari tabel sumber,
// diantrekan per saluran dengan kunci dedup, lalu dikirim dengan percobaan ulang bertahap.
package notify

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"net"
	"net/mail"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	ErrInvalid     = errors.New("pengaturan notifikasi tidak valid")
	ErrNotFound    = errors.New("saluran notifikasi tidak ditemukan")
	ErrConflict    = errors.New("saluran notifikasi sudah diubah")
	ErrForbidden   = errors.New("hanya administrator yang dapat mengelola notifikasi")
	ErrUnavailable = errors.New("notifikasi keluar belum tersedia")
)

// Events adalah kelompok peristiwa yang dapat dipilih per saluran.
var Events = []string{"finding", "quarantine", "agent", "vulnerability", "remediation", "license", "git"}

var severities = []string{"medium", "high", "critical"}

const (
	maxRecipients  = 10
	maxSettingText = 254
	MaxAttempts    = 8
)

// Settings memuat pengaturan saluran yang tidak rahasia. Kata sandi SMTP dan kunci HMAC webhook
// disimpan terpisah dalam bentuk terenkripsi.
type Settings struct {
	URL      string   `json:"url,omitempty"`
	Host     string   `json:"host,omitempty"`
	Port     int      `json:"port,omitempty"`
	Security string   `json:"security,omitempty"`
	Username string   `json:"username,omitempty"`
	From     string   `json:"from,omitempty"`
	To       []string `json:"to,omitempty"`
	LinkBase string   `json:"link_base,omitempty"`
}

// Input adalah permintaan admin untuk membuat atau mengubah saluran.
type Input struct {
	Kind            string   `json:"kind"`
	Name            string   `json:"name"`
	Enabled         bool     `json:"enabled"`
	Events          []string `json:"events"`
	MinSeverity     string   `json:"min_severity"`
	IncludePaths    bool     `json:"include_paths"`
	Settings        Settings `json:"settings"`
	Password        string   `json:"password,omitempty"`
	ExpectedVersion int      `json:"expected_version,omitempty"`
}

// Channel adalah tampilan saluran tanpa rahasia.
type Channel struct {
	ID           string    `json:"id"`
	Kind         string    `json:"kind"`
	Name         string    `json:"name"`
	Enabled      bool      `json:"enabled"`
	Events       []string  `json:"events"`
	MinSeverity  string    `json:"min_severity"`
	IncludePaths bool      `json:"include_paths"`
	Settings     Settings  `json:"settings"`
	Version      int       `json:"version"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

// Options memungkinkan pengujian memakai CA sendiri; nilai kosong memakai CA sistem.
type Options struct {
	RootCAs  *x509.CertPool
	Now      func() time.Time
	Timezone func(context.Context) (string, error)
}

type Service struct {
	db      *pgxpool.Pool
	aead    cipher.AEAD
	options Options
}

// New membuat layanan notifikasi. Kunci instalasi 32 byte diturunkan khusus untuk rahasia notifikasi.
func New(ctx context.Context, db *pgxpool.Pool, key []byte, options Options) (*Service, error) {
	if len(key) != 32 {
		return nil, ErrInvalid
	}
	var migration int
	if err := db.QueryRow(ctx, `SELECT version FROM heemalscan.schema_migrations
		WHERE version=19 AND name='0019_outbound_notifications.sql'`).Scan(&migration); err != nil {
		return nil, errors.New("migrasi 0019_outbound_notifications.sql belum diterapkan")
	}
	aead, err := newAEAD(key)
	if err != nil {
		return nil, err
	}
	if options.Now == nil {
		options.Now = time.Now
	}
	return &Service{db: db, aead: aead, options: options}, nil
}

// newAEAD menurunkan kunci khusus notifikasi dari kunci instalasi.
func newAEAD(key []byte) (cipher.AEAD, error) {
	derived := hmac.New(sha256.New, key)
	derived.Write([]byte("heemalscan/notify/secret/v1"))
	block, err := aes.NewCipher(derived.Sum(nil))
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func (s *Service) seal(secret []byte, channel string) []byte {
	nonce := make([]byte, s.aead.NonceSize())
	rand.Read(nonce)
	return s.aead.Seal(nonce, nonce, secret, []byte("notify|"+channel))
}

func (s *Service) open(sealed []byte, channel string) ([]byte, error) {
	size := s.aead.NonceSize()
	if len(sealed) < size {
		return nil, ErrInvalid
	}
	return s.aead.Open(nil, sealed[:size], sealed[size:], []byte("notify|"+channel))
}

func cleanText(value string, limit int) bool {
	return value == strings.TrimSpace(value) && utf8.ValidString(value) && len(value) <= limit &&
		!strings.ContainsAny(value, "\r\n\t\x00")
}

// validHTTPSURL menerima URL HTTPS tanpa kredensial di URL dan tanpa fragmen.
func validHTTPSURL(raw string, optional bool) bool {
	if raw == "" {
		return optional
	}
	if !cleanText(raw, 2048) {
		return false
	}
	parsed, err := url.Parse(raw)
	return err == nil && parsed.Scheme == "https" && parsed.Host != "" && parsed.User == nil &&
		parsed.Fragment == "" && parsed.Hostname() != ""
}

func validAddress(value string) bool {
	if !cleanText(value, maxSettingText) {
		return false
	}
	parsed, err := mail.ParseAddress(value)
	return err == nil && parsed.Address == value
}

// normalize memvalidasi masukan dan mengembalikan pengaturan yang boleh disimpan.
func (in *Input) normalize() error {
	if !cleanText(in.Name, 80) || in.Name == "" || !slices.Contains(severities, in.MinSeverity) ||
		len(in.Events) < 1 || len(in.Events) > len(Events) || !validHTTPSURL(in.Settings.LinkBase, true) {
		return ErrInvalid
	}
	seen := map[string]bool{}
	for _, event := range in.Events {
		if !slices.Contains(Events, event) || seen[event] {
			return ErrInvalid
		}
		seen[event] = true
	}
	slices.Sort(in.Events)
	s := &in.Settings
	switch in.Kind {
	case "webhook":
		if !validHTTPSURL(s.URL, false) || s.Host != "" || s.Port != 0 || s.Security != "" || s.Username != "" ||
			s.From != "" || len(s.To) != 0 || in.Password != "" {
			return ErrInvalid
		}
	case "email":
		if s.URL != "" || !cleanText(s.Host, maxSettingText) || s.Host == "" || strings.ContainsAny(s.Host, " /@:") ||
			s.Port < 1 || s.Port > 65535 || (s.Security != "starttls" && s.Security != "tls") ||
			!cleanText(s.Username, maxSettingText) || !validAddress(s.From) || len(s.To) < 1 || len(s.To) > maxRecipients ||
			!cleanText(in.Password, 512) {
			return ErrInvalid
		}
		for _, to := range s.To {
			if !validAddress(to) {
				return ErrInvalid
			}
		}
	default:
		return ErrInvalid
	}
	return nil
}

// blockedAddress menolak alamat yang tidak pernah menjadi tujuan notifikasi yang sah, seperti
// metadata cloud link-local. Alamat privat dan loopback tetap diizinkan untuk relai internal.
func blockedAddress(ip net.IP) bool {
	return ip == nil || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() || ip.IsInterfaceLocalMulticast()
}
