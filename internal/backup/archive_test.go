package backup

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
)

func TestArchiveVerifiesEncryptionAndContents(t *testing.T) {
	old := testKey(t)
	rotated := testKey(t)
	wrong := testKey(t)
	var encrypted bytes.Buffer
	inputs := map[string]string{"config/service.env": strings.Repeat("fixture-private-setting\n", 5000),
		"state/identity/identity.json": "private fixture", "state/identity/queue.sqlite": "fixture database"}
	if err := Write(&encrypted, []age.Recipient{old.Recipient(), rotated.Recipient()}, testManifest(), func(b *Builder) error {
		for name, content := range inputs {
			if _, err := b.Add(name, func(w io.Writer) error { _, err := io.WriteString(w, content); return err }); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(encrypted.Bytes(), []byte("fixture-private-setting")) {
		t.Fatal("backup contained cleartext")
	}
	f := testArchive(t, encrypted.Bytes())
	for _, key := range []*age.X25519Identity{old, rotated} {
		receipt, err := Inspect(f, []age.Identity{key}, "", func(entry Entry, r io.Reader) error {
			content, err := io.ReadAll(r)
			if string(content) != inputs[entry.Path] {
				t.Fatalf("backup content changed for %s", entry.Path)
			}
			return err
		})
		if err != nil || receipt.FileCount != len(inputs) || receipt.Source != testManifest().Source {
			t.Fatalf("unexpected receipt: %+v, %v", receipt, err)
		}
	}
	if _, err := Inspect(f, []age.Identity{wrong}, "", nil); err == nil {
		t.Fatal("unrelated recovery key was accepted")
	}
	if _, err := Inspect(f, []age.Identity{old}, strings.Repeat("0", 64), nil); err == nil {
		t.Fatal("incorrect expected checksum was accepted")
	}
	encrypted.Bytes()[4096] ^= 1
	if _, err := Inspect(testArchive(t, encrypted.Bytes()), []age.Identity{old}, "", nil); err == nil {
		t.Fatal("modified encrypted payload was accepted")
	}
}

func TestArchiveRejectsPathsAndConflictingEntries(t *testing.T) {
	for _, name := range []string{"../config/service.env", "config/../../database.dump", "config/pki//ca.key", "/config/service.env",
		"state/identity/.lock", "config/backup.env", `config\service.env`, "state/uploads/no-uuid.blob"} {
		if allowed("agent", name) {
			t.Fatalf("unsafe entry was accepted: %s", name)
		}
	}
	m := testManifest()
	m.Schema = 1
	for _, name := range []string{"config/service.env", "state/identity/identity.json", "state/identity/queue.sqlite", "config/service.env/child"} {
		m.Files = append(m.Files, Entry{Path: name, SHA256: strings.Repeat("1", 64)})
	}
	if err := m.validate(); err == nil {
		t.Fatal("manifest accepted a file used as a directory")
	}
	key := testKey(t)
	var encrypted bytes.Buffer
	seal, err := age.Encrypt(&encrypted, key.Recipient())
	if err != nil {
		t.Fatal(err)
	}
	z := zip.NewWriter(seal)
	if err := json.NewEncoder(mustEntry(t, z, header("manifest.json"))).Encode(testManifest()); err != nil {
		t.Fatal(err)
	}
	link := header("config/service.env")
	link.SetMode(os.ModeSymlink | 0600)
	mustEntry(t, z, link)
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	if err := seal.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := Inspect(testArchive(t, encrypted.Bytes()), []age.Identity{key}, "", nil); err == nil {
		t.Fatal("restore accepted a symbolic link")
	}
}

func mustEntry(t *testing.T, z *zip.Writer, h *zip.FileHeader) io.Writer {
	t.Helper()
	w, err := z.CreateHeader(h)
	if err != nil {
		t.Fatal(err)
	}
	return w
}

func testKey(t *testing.T) *age.X25519Identity {
	t.Helper()
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func testArchive(t *testing.T, data []byte) *os.File {
	t.Helper()
	name := filepath.Join(t.TempDir(), "test.hsbackup")
	if err := os.WriteFile(name, data, 0600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(name)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return f
}

func testManifest() Manifest {
	return Manifest{Role: "agent", Source: "00000000-0000-4000-8000-000000000001", CreatedAt: time.Unix(1800000000, 0).UTC(), AppVersion: "0.1.0-dev"}
}
