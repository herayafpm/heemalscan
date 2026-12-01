package detect

import (
	"bufio"
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func windowEngine(t *testing.T, window int, confidence string) *Engine {
	t.Helper()
	pack := ruleSet{SchemaVersion: 1, Version: "9.0.0", Rules: []rule{{
		ID: "test.window", Kind: "pattern", Languages: []string{"php"}, Category: "backdoor", Severity: "high",
		Confidence: confidence, Action: "review", Evidence: "test_window", Window: window,
		Signals: []string{`\beval\s*\(`, `\$_POST\b`},
	}}}
	input, err := json.Marshal(pack)
	if err != nil {
		t.Fatal(err)
	}
	engine, err := Compile(input)
	if err != nil {
		t.Fatal(err)
	}
	return engine
}

func windowLines(t *testing.T, engine *Engine, sources ...string) []int {
	t.Helper()
	run := engine.NewRun()
	for _, source := range sources {
		if err := run.Scan(bufio.NewReader(strings.NewReader(sample(source))), "a.php", "text/plain", 0); err != nil {
			t.Fatal(err)
		}
	}
	var lines []int
	for _, finding := range run.Finish("", false).Findings {
		lines = append(lines, finding.Evidence.Line)
	}
	return lines
}

func TestWindowJoinsSignalsAcrossNearbyLines(t *testing.T) {
	engine := windowEngine(t, 3, "medium")
	tests := []struct {
		name, source string
		want         []int
	}{
		{"satu baris", "<?php {eval}({post}['c']);\n", []int{1}},
		{"baris berurutan", "<?php\n$c = {post}['c'];\n{eval}($c);\n", []int{3}},
		{"tepat tiga baris", "<?php $c = {post}['c'];\n$d = $c;\n{eval}($d);\n", []int{3}},
		{"empat baris terpisah", "<?php $c = {post}['c'];\n$d = $c;\n$e = $d;\n{eval}($e);\n", nil},
		{"baris kosong tetap dihitung", "<?php $c = {post}['c'];\n\n\n{eval}($c);\n", nil},
		{"komentar dihitung tanpa sinyal", "<?php $c = 1;\n// {eval}({post})\n$d = 2;\n", nil},
		{"komentar di antara sinyal", "<?php $c = {post}['c'];\n// catatan\n{eval}($c);\n", []int{3}},
		{"urutan terbalik", "<?php {eval}($c);\n$c = {post}['c'];\n", []int{2}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := windowLines(t, engine, test.source); !slices.Equal(got, test.want) {
				t.Fatalf("baris temuan %v, ingin %v", got, test.want)
			}
		})
	}
	// Setiap berkas memiliki jendela sendiri: sinyal di akhir satu berkas tidak bergabung
	// dengan sinyal di awal berkas berikutnya.
	if got := windowLines(t, engine, "<?php $c = {post}['c'];", "<?php {eval}($c);"); got != nil {
		t.Fatalf("jendela bocor antarberkas: %v", got)
	}
	if got := windowLines(t, windowEngine(t, 0, "medium"), "<?php\n$c = {post}['c'];\n{eval}($c);\n"); got != nil {
		t.Fatalf("aturan tanpa jendela tetap satu baris: %v", got)
	}
}

func TestWindowLimitsAreValidated(t *testing.T) {
	base := rule{ID: "test.window", Kind: "pattern", Languages: []string{"php"}, Category: "backdoor", Severity: "high",
		Confidence: "medium", Action: "review", Evidence: "test_window", Signals: []string{`a`, `b`}}
	invalid := map[string]func(*rule){
		"terlalu lebar":    func(r *rule) { r.Window = MaxWindow + 1 },
		"negatif":          func(r *rule) { r.Window = -1 },
		"keyakinan tinggi": func(r *rule) { r.Window, r.Confidence = 3, "high" },
		"satu sinyal":      func(r *rule) { r.Window, r.Signals = 3, []string{`a`} },
		"aturan rahasia": func(r *rule) {
			r.Window, r.Kind, r.Category, r.Action = 3, "secret", "secret", "notify"
		},
		"signature hash": func(r *rule) {
			*r = rule{ID: "test.hash", Kind: "sha256", Category: "malware", Severity: "high", Confidence: "low",
				Action: "review", Evidence: "x", Hash: strings.Repeat("a", 64), Window: 2}
		},
	}
	for name, mutate := range invalid {
		candidate := base
		mutate(&candidate)
		input, err := json.Marshal(ruleSet{SchemaVersion: 1, Version: "9.0.0", Rules: []rule{candidate}})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Compile(input); err == nil {
			t.Errorf("%s: jendela tidak valid diterima", name)
		}
	}
}
