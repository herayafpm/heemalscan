package backup

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"regexp"
	"strings"
	"time"

	"filippo.io/age"
	"github.com/herayafpm/heemalscan/internal/agentlink"
)

const maxEntries = 32768
const maxManifest = 12 << 20
const maxArchive = 16 << 40

var digest = regexp.MustCompile(`^[0-9a-f]{64}$`)
var component = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,95}$`)

type Entry struct {
	Path   string `json:"path"`
	Bytes  int64  `json:"bytes"`
	SHA256 string `json:"sha256"`
}

type Manifest struct {
	Schema         int       `json:"schema_version"`
	Role           string    `json:"role"`
	Source         string    `json:"source_id"`
	CreatedAt      time.Time `json:"created_at"`
	AppVersion     string    `json:"app_version"`
	ExpectedAgents []string  `json:"expected_agents,omitempty"`
	Files          []Entry   `json:"files"`
}

type Builder struct {
	archive  *zip.Writer
	manifest Manifest
	seen     map[string]bool
}

func Write(out io.Writer, recipients []age.Recipient, manifest Manifest, collect func(*Builder) error) error {
	sealed, err := age.Encrypt(out, recipients...)
	if err != nil {
		return err
	}
	manifest.Schema = 1
	manifest.Files = nil
	b := Builder{archive: zip.NewWriter(sealed), manifest: manifest, seen: map[string]bool{}}
	if err := collect(&b); err != nil {
		return err
	}
	if err := b.manifest.validate(); err != nil {
		return err
	}
	data, err := json.Marshal(b.manifest)
	if err != nil || len(data) > maxManifest {
		return errors.New("manifest backup melebihi batas")
	}
	file, err := b.archive.CreateHeader(header("manifest.json"))
	if err != nil {
		return err
	}
	if _, err := file.Write(data); err != nil {
		return err
	}
	if err := b.archive.Close(); err != nil {
		return err
	}
	return sealed.Close()
}

func header(name string) *zip.FileHeader {
	h := &zip.FileHeader{Name: name, Method: zip.Store}
	h.SetMode(0600)
	return h
}

func (b *Builder) Add(name string, produce func(io.Writer) error) (Entry, error) {
	var entry Entry
	if !allowed(b.manifest.Role, name) || b.seen[name] || len(b.seen) >= maxEntries {
		return entry, fmt.Errorf("entri backup tidak valid: %s", name)
	}
	f, err := b.archive.CreateHeader(header(name))
	if err != nil {
		return entry, err
	}
	h := sha256.New()
	out := &countWriter{writer: io.MultiWriter(f, h)}
	if err := produce(out); err != nil {
		return entry, err
	}
	entry = Entry{Path: name, Bytes: out.bytes, SHA256: hex.EncodeToString(h.Sum(nil))}
	b.seen[name] = true
	b.manifest.Files = append(b.manifest.Files, entry)
	return entry, nil
}

type countWriter struct {
	writer io.Writer
	bytes  int64
}

func (w *countWriter) Write(p []byte) (int, error) {
	if int64(len(p)) > maxArchive-w.bytes {
		return 0, errors.New("ukuran entri backup melebihi batas")
	}
	n, err := w.writer.Write(p)
	w.bytes += int64(n)
	return n, err
}

func allowed(role, name string) bool {
	parts := strings.Split(name, "/")
	if len(parts) > 8 {
		return false
	}
	for _, part := range parts {
		if !component.MatchString(part) {
			return false
		}
	}
	if parts[0] == "config" {
		return len(parts) >= 2 && parts[1] != "backup.env"
	}
	if role == "server" && name == "database.dump" {
		return true
	}
	if len(parts) != 3 || parts[0] != "state" {
		return false
	}
	id, suffix := strings.CutSuffix(parts[2], path.Ext(parts[2]))
	switch {
	case role == "server" && parts[1] == "uploads":
		return suffix && path.Ext(parts[2]) == ".blob" && agentlink.IDPattern.MatchString(id)
	case role == "agent" && parts[1] == "identity":
		return parts[2] == "identity.json" || parts[2] == "queue.sqlite"
	case role == "agent" && parts[1] == "quarantine":
		return agentlink.IDPattern.MatchString(id) && (strings.HasSuffix(parts[2], ".blob") || strings.HasSuffix(parts[2], ".act") || strings.HasSuffix(parts[2], ".json"))
	default:
		return false
	}
}

func (m Manifest) validate() error {
	if m.Schema != 1 || !agentlink.IDPattern.MatchString(m.Source) || m.CreatedAt.IsZero() ||
		m.AppVersion == "" || len(m.AppVersion) > 96 || len(m.Files) > maxEntries || len(m.ExpectedAgents) > maxEntries {
		return errors.New("identitas atau format manifest tidak valid")
	}
	required := []string{"config/service.env"}
	switch m.Role {
	case "server":
		required = append(required, "config/auth.env", "config/db.env", "config/pki/installation.key", "config/pki/ca.crt", "config/pki/ca.key", "config/tls/server.crt", "config/tls/server.key", "database.dump")
	case "agent":
		required = append(required, "state/identity/identity.json", "state/identity/queue.sqlite")
		if len(m.ExpectedAgents) != 0 {
			return errors.New("manifest agent tidak boleh memuat daftar agent lain")
		}
	default:
		return errors.New("jenis backup tidak dikenal")
	}
	seen := map[string]bool{}
	var total int64
	for _, f := range m.Files {
		if !allowed(m.Role, f.Path) || seen[f.Path] || f.Bytes < 0 || f.Bytes > maxArchive-total || !digest.MatchString(f.SHA256) {
			return errors.New("daftar file manifest tidak valid")
		}
		seen[f.Path] = true
		total += f.Bytes
	}
	for _, name := range required {
		if !seen[name] {
			return fmt.Errorf("backup tidak berisi %s", name)
		}
	}
	for _, f := range m.Files {
		for parent := path.Dir(f.Path); parent != "."; parent = path.Dir(parent) {
			if seen[parent] {
				return errors.New("file dan direktori backup bertumpang tindih")
			}
		}
	}
	clear(seen)
	for _, id := range m.ExpectedAgents {
		if !agentlink.IDPattern.MatchString(id) || seen[id] {
			return errors.New("daftar cakupan agent tidak valid")
		}
		seen[id] = true
	}
	return nil
}

type Receipt struct {
	Status         string    `json:"status"`
	Role           string    `json:"role"`
	Source         string    `json:"source_id,omitempty"`
	CreatedAt      time.Time `json:"created_at,omitzero"`
	AppVersion     string    `json:"app_version,omitempty"`
	Archive        string    `json:"archive,omitempty"`
	SHA256         string    `json:"sha256,omitempty"`
	FileCount      int       `json:"file_count,omitempty"`
	ExpectedAgents []string  `json:"expected_agents,omitempty"`
	Reason         string    `json:"reason,omitempty"`
}

func (m Manifest) receipt(name, checksum string) Receipt {
	return Receipt{Status: "complete", Role: m.Role, Source: m.Source, CreatedAt: m.CreatedAt, AppVersion: m.AppVersion, Archive: name,
		SHA256: checksum, FileCount: len(m.Files), ExpectedAgents: m.ExpectedAgents}
}

func Inspect(file *os.File, identities []age.Identity, expected string, save func(Entry, io.Reader) error) (Receipt, error) {
	var receipt Receipt
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxArchive {
		return receipt, errors.New("file backup tidak valid")
	}
	h := sha256.New()
	if _, err := io.Copy(h, io.NewSectionReader(file, 0, info.Size())); err != nil {
		return receipt, err
	}
	checksum := hex.EncodeToString(h.Sum(nil))
	if expected != "" && expected != checksum {
		return receipt, errors.New("checksum arsip terenkripsi berbeda")
	}
	r, length, err := age.DecryptReaderAt(file, info.Size(), identities...)
	if err != nil {
		return receipt, fmt.Errorf("backup tidak dapat didekripsi: %w", err)
	}
	z, err := zip.NewReader(r, length)
	if err != nil || len(z.File) < 2 || len(z.File) > maxEntries+1 || z.Comment != "" {
		return receipt, errors.New("struktur arsip backup tidak valid")
	}
	files := make(map[string]*zip.File, len(z.File))
	for _, f := range z.File {
		if files[f.Name] != nil || !f.Mode().IsRegular() || f.Method != zip.Store ||
			f.UncompressedSize64 > maxArchive || f.CompressedSize64 != f.UncompressedSize64 {
			return receipt, errors.New("entri arsip backup tidak valid")
		}
		files[f.Name] = f
	}
	manifest, err := readManifest(files["manifest.json"])
	if err != nil || len(manifest.Files) != len(files)-1 {
		return receipt, errors.Join(errors.New("manifest dan arsip backup tidak cocok"), err)
	}
	for _, entry := range manifest.Files {
		f := files[entry.Path]
		if f == nil || f.UncompressedSize64 != uint64(entry.Bytes) {
			return receipt, errors.New("ukuran entri berbeda dari manifest")
		}
		if err := inspectEntry(f, entry, save); err != nil {
			return receipt, fmt.Errorf("verifikasi %s: %w", entry.Path, err)
		}
	}
	after, err := file.Stat()
	if err != nil || after.Size() != info.Size() || after.ModTime() != info.ModTime() {
		return receipt, errors.New("arsip berubah selama verifikasi")
	}
	return manifest.receipt(path.Base(file.Name()), checksum), nil
}

func readManifest(f *zip.File) (Manifest, error) {
	var manifest Manifest
	if f == nil || f.UncompressedSize64 > maxManifest {
		return manifest, errors.New("manifest backup hilang atau terlalu besar")
	}
	content, err := f.Open()
	if err != nil {
		return manifest, err
	}
	defer content.Close()
	dec := json.NewDecoder(content)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&manifest); err != nil {
		return manifest, err
	}
	if dec.Decode(new(any)) != io.EOF {
		return manifest, errors.New("isi tambahan setelah manifest")
	}
	return manifest, manifest.validate()
}

func inspectEntry(f *zip.File, entry Entry, save func(Entry, io.Reader) error) error {
	content, err := f.Open()
	if err != nil {
		return err
	}
	defer content.Close()
	h := sha256.New()
	input := io.TeeReader(content, h)
	if save == nil {
		_, err = io.Copy(io.Discard, input)
	} else {
		err = save(entry, input)
	}
	if err == nil && hex.EncodeToString(h.Sum(nil)) != entry.SHA256 {
		return errors.New("checksum isi tidak cocok")
	}
	return err
}
