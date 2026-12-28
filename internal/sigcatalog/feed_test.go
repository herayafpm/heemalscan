package sigcatalog

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func aprensecCSV(rows ...string) string {
	header := "sha256,sha1,md5,family,file_type,research,clamav,yara,first_seen,listed"
	if len(rows) == 0 {
		return header + "\n"
	}
	return header + "\n" + strings.Join(rows, "\n") + "\n"
}

func TestParseAprensecCSV(t *testing.T) {
	template := Entry{Category: "malware", Severity: "high", Source: "aprensec"}
	first, second, third := hashOf("satu"), hashOf("dua"), hashOf("tiga")
	input := "\xef\xbb\xbf" + aprensecCSV(
		first+",aa,bb,Emotet,Other,Unit 42,,rule,2023-01-01,2026-12-28",
		second+",cc,dd,\"Cobalt Strike / X\",Windows program,PRODAFT,,rule,2024-02-02,2026-12-27",
		third+",ee,ff,,Other,ESET,,rule,2021-03-03,bukan-tanggal",
	)
	entries, info, err := ParseAprensecCSV(strings.NewReader(input), template)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 3 || info.Entries != 3 || info.License != AprensecLicense || info.ListedMax != "2026-12-28" {
		t.Fatalf("ringkasan feed salah: %+v, %d entri", info, len(entries))
	}
	wantFamilies := []string{"aprensec.emotet", "aprensec.cobalt-strike-x", "aprensec.unknown"}
	for i, want := range wantFamilies {
		if entries[i].SHA256 != []string{first, second, third}[i] || entries[i].Family != want ||
			entries[i].Category != "malware" || entries[i].Severity != "high" || entries[i].Source != "aprensec" {
			t.Fatalf("entri %d salah: %+v", i, entries[i])
		}
		if !entries[i].valid() {
			t.Fatalf("entri %d tidak valid: %+v", i, entries[i])
		}
	}
}

func TestParseAprensecCSVRejectsInvalidInput(t *testing.T) {
	template := Entry{Category: "malware", Severity: "high", Source: "aprensec"}
	good := hashOf("valid")
	row := func(hash, family string) string {
		return hash + ",aa,bb," + family + ",Other,Unit 42,,rule,2023-01-01,2026-12-28"
	}
	badTemplate := template
	badTemplate.Category = "diagnostic"
	cases := map[string]struct {
		input    string
		template Entry
	}{
		"header salah":     {strings.Replace(aprensecCSV(), "sha256", "sha-256", 1), template},
		"header hilang":    {"", template},
		"hash pendek":      {aprensecCSV(row("abcd", "Emotet")), template},
		"hash huruf besar": {aprensecCSV(row(strings.ToUpper(good), "Emotet")), template},
		"hash ganda":       {aprensecCSV(row(good, "Emotet"), row(good, "Amadey")), template},
		"kolom kurang":     {aprensecCSV(good + ",aa,bb,Emotet"), template},
		"feed kosong":      {aprensecCSV(), template},
		"kategori salah":   {aprensecCSV(row(good, "Emotet")), badTemplate},
		"sumber salah":     {aprensecCSV(row(good, "Emotet")), Entry{Category: "malware", Severity: "high", Source: "Aprensec"}},
		"severity salah":   {aprensecCSV(row(good, "Emotet")), Entry{Category: "malware", Severity: "low", Source: "aprensec"}},
	}
	for name, tc := range cases {
		if _, _, err := ParseAprensecCSV(strings.NewReader(tc.input), tc.template); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: input tidak valid harus ditolak, err=%v", name, err)
		}
	}
}

func TestFamilyCodeLengthAndCharacters(t *testing.T) {
	template := Entry{Category: "malware", Severity: "critical", Source: "aprensec"}
	longName := strings.Repeat("Keluarga Sekali / ", 20)
	input := aprensecCSV(hashOf("panjang") + ",aa,bb," + longName + ",Other,Unit 42,,rule,2023-01-01,2026-12-28")
	entries, _, err := ParseAprensecCSV(strings.NewReader(input), template)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries[0].Family) != 64 || !strings.HasPrefix(entries[0].Family, "aprensec.keluarga-sekali-") ||
		!codePattern.MatchString(entries[0].Family) {
		t.Fatalf("kode keluarga panjang salah: %q", entries[0].Family)
	}
	entries, _, err = ParseAprensecCSV(strings.NewReader(aprensecCSV(hashOf("sumber")+",aa,bb,Emotet,Other,Unit 42,,rule,2023-01-01,2026-12-28")),
		Entry{Category: "malware", Severity: "high", Source: strings.Repeat("s", 64)})
	if err != nil {
		t.Fatal(err)
	}
	if !codePattern.MatchString(entries[0].Family) || len(entries[0].Family) > 64 {
		t.Fatalf("kode keluarga dengan sumber panjang salah: %q", entries[0].Family)
	}
}

func TestFetchAprensecHTTPS(t *testing.T) {
	template := Entry{Category: "malware", Severity: "high", Source: "aprensec"}
	body := aprensecCSV(hashOf("jaringan") + ",aa,bb,Emotet,Other,Unit 42,,rule,2023-01-01,2026-12-28")
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("User-Agent") != "heemalscan-update-package" {
			t.Errorf("User-Agent tidak sesuai: %q", r.Header.Get("User-Agent"))
		}
		if r.URL.Path == "/fail" {
			http.Error(w, "gagal", http.StatusServiceUnavailable)
			return
		}
		_, _ = io.WriteString(w, body)
	}))
	defer server.Close()
	entries, info, err := FetchAprensec(context.Background(), server.Client(), server.URL+"/feed.csv", template)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte(body))
	if len(entries) != 1 || info.Entries != 1 || info.License != AprensecLicense ||
		info.URL != server.URL+"/feed.csv" || info.SHA256 != hex.EncodeToString(digest[:]) || info.ListedMax != "2026-12-28" {
		t.Fatalf("hasil fetch salah: %+v %+v", entries, info)
	}
	if note := FeedNote(info); !strings.Contains(note, "CC0-1.0") || !strings.Contains(note, info.SHA256) || strings.ContainsAny(note, "\r\n\t") {
		t.Fatalf("catatan provenance salah: %q", note)
	}
	if _, _, err := FetchAprensec(context.Background(), server.Client(), server.URL+"/fail", template); err == nil {
		t.Fatal("status non-200 harus ditolak")
	}
	if _, _, err := FetchAprensec(context.Background(), server.Client(), strings.Replace(server.URL, "https://", "http://", 1), template); !errors.Is(err, ErrInvalid) {
		t.Fatalf("URL HTTP harus ditolak: %v", err)
	}
	if _, _, err := FetchAprensec(context.Background(), server.Client(), "https://127.0.0.1:1/feed.csv", template); err == nil {
		t.Fatal("kegagalan jaringan harus dilaporkan")
	}
}
