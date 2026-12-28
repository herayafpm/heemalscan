package sigcatalog

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/herayafpm/heemalscan/internal/detect"
)

func hashOf(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}

func TestAddCreatesRegistryAndSkipsDuplicates(t *testing.T) {
	dir := t.TempDir()
	sample := filepath.Join(dir, "sampel.bin")
	if err := os.WriteFile(sample, []byte("sampel sintetis terverifikasi"), 0600); err != nil {
		t.Fatal(err)
	}
	hash, err := HashFile(sample)
	if err != nil || hash != hashOf("sampel sintetis terverifikasi") {
		t.Fatalf("hash berkas salah: %s %v", hash, err)
	}
	if _, err := HashFile(dir); err == nil {
		t.Fatal("direktori diperlakukan sebagai sampel")
	}
	registry := filepath.Join(dir, "own.hsreg")
	entry := Entry{SHA256: hash, Category: "backdoor", Severity: "critical", Family: "fixture.webshell", Source: "own"}
	added, err := Add(registry, "kasus uji 1", []Entry{entry})
	if err != nil || added != 1 {
		t.Fatalf("entri pertama tidak tercatat: %d %v", added, err)
	}
	if added, err := Add(registry, "", []Entry{entry}); err != nil || added != 0 {
		t.Fatalf("entri sama harus dilewati: %d %v", added, err)
	}
	changed := entry
	changed.Severity = "high"
	if _, err := Add(registry, "", []Entry{changed}); !errors.Is(err, ErrConflict) {
		t.Fatalf("klasifikasi berbeda diterima: %v", err)
	}
	if _, err := Add(registry, "baris\nbaru", []Entry{entry}); err == nil {
		t.Fatal("catatan multi-baris diterima")
	}
	raw, err := os.ReadFile(registry)
	if err != nil {
		t.Fatal(err)
	}
	want := "HSREG1\n# kasus uji 1\n" + hash + " backdoor critical fixture.webshell own\n"
	if string(raw) != want {
		t.Fatalf("isi registri tidak sesuai:\n%s", raw)
	}
	entries, err := ReadRegistry(bytes.NewReader(raw))
	if err != nil || len(entries) != 1 || entries[0] != entry {
		t.Fatalf("registri tidak terbaca ulang: %+v %v", entries, err)
	}
}

func TestReadRegistryRejectsInvalidLines(t *testing.T) {
	good := hashOf("a")
	for name, input := range map[string]string{
		"magic salah":      "HSREG2\n",
		"kategori":         "HSREG1\n" + good + " diagnostic high x own\n",
		"severity":         "HSREG1\n" + good + " malware low x own\n",
		"sumber kosong":    "HSREG1\n" + good + " malware high x\n",
		"sumber salah":     "HSREG1\n" + good + " malware high x Own\n",
		"hash ganda":       "HSREG1\n" + good + " malware high x own\n" + good + " malware high x own\n",
		"tab":              "HSREG1\n" + good + "\tmalware high x own\n",
		"cr di tengah":     "HSREG1\n" + good + " malware\rhigh x own\n",
		"hash huruf besar": "HSREG1\n" + strings.ToUpper(good) + " malware high x own\n",
	} {
		if _, err := ReadRegistry(strings.NewReader(input)); err == nil {
			t.Errorf("%s: registri tidak valid diterima", name)
		}
	}
	// Registri disunting manusia, jadi akhir baris CRLF dari editor Windows diterima.
	entries, err := ReadRegistry(strings.NewReader("HSREG1\r\n\r\n# catatan bebas\r\n" + good + " malware high x own\r\n"))
	if err != nil || len(entries) != 1 {
		t.Fatalf("komentar dan baris kosong harus diizinkan: %v", err)
	}
}

func TestBuildMergesSourcesByPriority(t *testing.T) {
	shared, own, vendor := hashOf("bersama"), hashOf("milik sendiri"), hashOf("vendor")
	first := []Entry{
		{SHA256: shared, Category: "backdoor", Severity: "critical", Family: "own.webshell", Source: "own"},
		{SHA256: own, Category: "malware", Severity: "high", Family: "own.miner", Source: "own"},
	}
	second := []Entry{
		{SHA256: shared, Category: "malware", Severity: "high", Family: "vendor.generic", Source: "vendor"},
		{SHA256: vendor, Category: "malware", Severity: "critical", Family: "vendor.botnet", Source: "vendor"},
	}
	catalog, summary, err := Build("2026.12.1", first, second)
	if err != nil {
		t.Fatal(err)
	}
	if summary.Entries != 3 || summary.Overridden != 1 || summary.BySource["own"] != 2 || summary.BySource["vendor"] != 1 {
		t.Fatalf("ringkasan salah: %+v", summary)
	}
	set, err := detect.ParseSignatures(bytes.NewReader(catalog))
	if err != nil || set.Len() != 3 {
		t.Fatalf("katalog tidak valid: %v", err)
	}
	if finding, ok := set.Match(shared); !ok || finding.Evidence.Code != "own.webshell" || finding.Severity != "critical" {
		t.Fatalf("prioritas sumber tidak dihormati: %+v", finding)
	}
	if strings.Contains(string(catalog), " own\n") || strings.Contains(string(catalog), "vendor\n") {
		t.Fatal("kode sumber tidak boleh ikut ke katalog yang dikirim")
	}
	again, _, err := Build("2026.12.1", first, second)
	if err != nil || !bytes.Equal(again, catalog) {
		t.Fatal("katalog harus deterministik")
	}
	if _, _, err := Build("2026.12.1"); err == nil {
		t.Fatal("katalog kosong diterima")
	}
	if _, _, err := Build("2026.12", first); err == nil {
		t.Fatal("versi tidak valid diterima")
	}
}
