package detect

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
)

func digestOf(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}

func TestSignatureSetMatchesExactHash(t *testing.T) {
	known, other := digestOf("sintetis-satu"), digestOf("sintetis-dua")
	catalog := "HSSIG1 2026.11.30\n" +
		known + " backdoor critical fixture.family-a\n" +
		other + " malware high fixture.family-b\n"
	set, err := ParseSignatures(strings.NewReader(catalog))
	if err != nil {
		t.Fatal(err)
	}
	if set.Version() != "2026.11.30" || set.Len() != 2 {
		t.Fatalf("katalog salah dibaca: %s %d", set.Version(), set.Len())
	}
	finding, ok := set.Match(known)
	if !ok || finding.RuleID != SignatureRuleID || finding.Action != "quarantine_candidate" ||
		finding.Confidence != "high" || finding.Severity != "critical" || finding.Category != "backdoor" ||
		finding.Evidence.Code != "fixture.family-a" || finding.RuleVersion != "2026.11.30" || finding.Version("1.1.0") != "2026.11.30" {
		t.Fatalf("temuan salah: %+v ok=%t", finding, ok)
	}
	if _, ok := set.Match(digestOf("sintetis-satu\n")); ok {
		t.Fatal("hash berbeda tidak boleh cocok")
	}
	if _, ok := set.Match(strings.ToUpper(known)); !ok {
		t.Fatal("hash huruf besar dari pemanggil tetap harus dibandingkan sebagai byte")
	}
	if _, ok := set.Match("zz"); ok {
		t.Fatal("digest tidak valid cocok")
	}
	var empty *SignatureSet
	if _, ok := empty.Match(known); ok {
		t.Fatal("katalog nil cocok")
	}
}

func TestSignatureSetRejectsInvalidCatalogs(t *testing.T) {
	good := digestOf("a")
	line := func(fields ...string) string { return "HSSIG1 1.0.0\n" + strings.Join(fields, " ") + "\n" }
	tests := map[string]string{
		"kosong":                "",
		"tanpa baris data":      "HSSIG1 1.0.0\n",
		"magic salah":           "HSSIG2 1.0.0\n" + good + " malware high x\n",
		"versi salah":           "HSSIG1 1.0\n" + good + " malware high x\n",
		"kategori diagnosa":     line(good, "diagnostic", "high", "x"),
		"severity rendah":       line(good, "malware", "low", "x"),
		"hash pendek":           line(good[:63], "malware", "high", "x"),
		"hash huruf besar":      line(strings.ToUpper(good), "malware", "high", "x"),
		"keluarga salah":        line(good, "malware", "high", "Bad Name"),
		"kolom kurang":          line(good, "malware", "high"),
		"kolom lebih":           line(good, "malware", "high", "x", "y"),
		"tab":                   "HSSIG1 1.0.0\n" + good + "\tmalware high x\n",
		"hash ganda":            "HSSIG1 1.0.0\n" + good + " malware high x\n" + good + " backdoor high y\n",
		"baris terlalu panjang": "HSSIG1 1.0.0\n" + good + " malware high " + strings.Repeat("a", 200) + "\n",
		"baris kosong":          "HSSIG1 1.0.0\n\n" + good + " malware high x\n",
		"crlf":                  "HSSIG1 1.0.0\r\n" + good + " malware high x\r\n",
	}
	for name, input := range tests {
		if _, err := ParseSignatures(strings.NewReader(input)); err == nil {
			t.Errorf("%s: katalog tidak valid diterima", name)
		}
	}
}

func TestSignatureSetEnforcesEntryLimit(t *testing.T) {
	var builder strings.Builder
	builder.WriteString("HSSIG1 1.0.0\n")
	for i := 0; i <= MaxSignatures; i++ {
		fmt.Fprintf(&builder, "%s malware high x\n", digestOf(fmt.Sprint(i)))
	}
	if _, err := ParseSignatures(strings.NewReader(builder.String())); err == nil {
		t.Fatal("jumlah entri di atas batas diterima")
	}
}

func TestSignatureApplyPlacesFindingFirstAndRespectsLimit(t *testing.T) {
	digest := digestOf("sintetis-tiga")
	set, err := ParseSignatures(strings.NewReader("HSSIG1 1.0.0\n" + digest + " malware high fixture.family\n"))
	if err != nil {
		t.Fatal(err)
	}
	result := &Result{Status: "analyzed", Findings: []Finding{{RuleID: "php.dynamic-request", Action: "review"}}}
	if !set.Apply(result, digest) || result.Findings[0].RuleID != SignatureRuleID || len(result.Findings) != 2 {
		t.Fatalf("temuan tidak ditempatkan di depan: %+v", result.Findings)
	}
	if !set.Apply(result, digest) || len(result.Findings) != 2 {
		t.Fatal("penerapan ulang menggandakan temuan")
	}
	full := &Result{Status: "analyzed"}
	for i := 0; i < MaxFindings; i++ {
		full.Findings = append(full.Findings, Finding{RuleID: fmt.Sprintf("fixture.rule-%d", i), Action: "review"})
	}
	if !set.Apply(full, digest) || len(full.Findings) != MaxFindings || full.Findings[0].RuleID != SignatureRuleID ||
		!full.Truncated || full.Status != "partial" {
		t.Fatalf("batas temuan tidak dihormati: %+v", full)
	}
	if set.Apply(&Result{}, digestOf("lain")) {
		t.Fatal("hash lain diterapkan")
	}
}

func BenchmarkParseSignaturesAtLimit(b *testing.B) {
	var builder strings.Builder
	builder.WriteString("HSSIG1 1.0.0\n")
	for i := 0; i < MaxSignatures; i++ {
		fmt.Fprintf(&builder, "%s malware high fixture.family-%d\n", digestOf(fmt.Sprint(i)), i%50)
	}
	input := builder.String()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		set, err := ParseSignatures(strings.NewReader(input))
		if err != nil || set.Len() != MaxSignatures {
			b.Fatal(err)
		}
	}
	b.ReportMetric(float64(len(input))/(1<<20), "MiB/katalog")
}
