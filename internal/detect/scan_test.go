package detect

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func TestBaselineSignalsAndCoverage(t *testing.T) {
	tests := []struct {
		name, source, media, status string
		want                        []string
	}{
		{"project.php", "<?php\nassert('sample'); isset($_GET);\n", "text/plain", "analyzed", []string{"php.dynamic-request"}},
		{"project.js", "eval('1'); void(req.query);\n", "text/plain", "analyzed", []string{"javascript.dynamic-input"}},
		{"project.tsx", "eval('1'); void(process.argv);\n", "text/plain", "analyzed", []string{"javascript.dynamic-input"}},
		{"worker.py", "eval('1'); print(sys.argv)\n", "text/plain", "analyzed", []string{"python.dynamic-input"}},
		{"worker", "#!/usr/bin/env python3\nexec('pass'); print(sys.argv)\n", "text/plain", "analyzed", []string{"python.dynamic-input"}},
		{"real.php", "<?php\nassert($ready);\nprint($_GET['label']);\n", "text/plain", "analyzed", nil},
		{"real.ts", "const label = request.query.label;\n// eval('1'); request.query\n", "text/plain", "analyzed", nil},
		{"real.py", "import os\nvalue = os.environ.get('API_KEY')\n", "text/plain", "analyzed", nil},
		{"app.env", "API_KEY=${FROM_SECRET_STORE}\nPASSWORD='example'\n", "text/plain", "analyzed", nil},
		{".env", "API_KEY=\"fixture-value-for-redaction\"\n", "text/plain", "analyzed", []string{"secret.literal-credential"}},
		{"config.json", "{\"password\":\"fixture-value-for-redaction\"}", "application/json", "analyzed", []string{"secret.literal-credential"}},
		{"generic.pem", "-----BEGIN " + "PRIVATE KEY-----\nnot-a-real-key\n", "text/plain", "partial", []string{"secret.private-key-header"}},
		{"encoded.js", "eval(atob(\"" + strings.Repeat("abcd", 40) + "\"))", "text/plain", "analyzed", []string{"javascript.decode-execute", "generic.encoded-literal"}},
		{"asset.js", "const fixture = \"" + strings.Repeat("abcd", 40) + "\"", "text/plain", "analyzed", nil},
		{"main.py", "escaped = \"" + strings.Repeat("\\x41", 12) + "\"", "text/plain", "analyzed", []string{"generic.escaped-bytes"}},
		{"test.txt", "heemalscan-rule-self-test-v1", "text/plain", "analyzed", []string{"diagnostic.fixture-hash"}},
		{"module.rb", "puts 'hello world'\n", "text/plain", "partial", nil},
		{"blob.py", "\x00\xff\x00", "application/octet-stream", "unsupported", nil},
		{"long.js", strings.Repeat("a", maxLineBytes+1) + "\n", "text/plain", "partial", nil},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			result := analyzeFixture(t, test.name, test.source, test.media)
			var ids []string
			for _, finding := range result.Findings {
				ids = append(ids, finding.RuleID)
				if finding.Action == "quarantine_candidate" || (finding.Category == "secret" &&
					(finding.Action != "notify" || !finding.Evidence.Redacted || finding.Evidence.Line != 1)) {
					t.Fatalf("unexpected action or evidence: %+v", finding)
				}
			}
			raw, err := json.Marshal(result)
			if err != nil || strings.Contains(string(raw), "fixture-value-for-redaction") || strings.Contains(string(raw), "not-a-real-key") {
				t.Fatal("report leaked source content")
			}
			if result.Status != test.status || result.RuleSetVersion != "1.1.0" || !slices.Equal(ids, test.want) {
				t.Fatalf("unexpected result %+v", result)
			}
		})
	}
}

func TestFindingCapPreservesStrongEvidence(t *testing.T) {
	engine, err := Default()
	if err != nil {
		t.Fatal(err)
	}
	run := engine.NewRun()
	for member := 1; member <= MaxFindings+2; member++ {
		encoded := "b64decode(\"" + strings.Repeat("abcd", 40) + "\")"
		if err := run.Scan(bufio.NewReader(strings.NewReader(encoded)), "script.js", "text/plain", member); err != nil {
			t.Fatal(err)
		}
	}
	source := "PASSWORD=\"fixture-value-for-redaction\""
	if err := run.Scan(bufio.NewReader(strings.NewReader(source)), ".env", "text/plain", MaxFindings+3); err != nil {
		t.Fatal(err)
	}
	result := run.Finish("", false)
	if !result.Truncated || len(result.Findings) != MaxFindings || result.Findings[0].RuleID != "secret.literal-credential" ||
		result.Findings[0].Evidence.Member != MaxFindings+3 || !slices.Contains(result.Reasons, "finding_limit") {
		t.Fatalf("weak indicators hid strong evidence: %+v", result)
	}
}

func analyzeFixture(t *testing.T, name, source, media string) *Result {
	t.Helper()
	engine, err := Default()
	if err != nil {
		t.Fatal(err)
	}
	run := engine.NewRun()
	if err := run.Scan(bufio.NewReader(strings.NewReader(source)), name, media, 0); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte(source))
	return run.Finish(hex.EncodeToString(digest[:]), false)
}

func TestInvalidRulePacks(t *testing.T) {
	invalid := []string{
		strings.Replace(string(baseline), "\"schema_version\": 1", "\"schema_version\": 2", 1),
		strings.Replace(string(baseline), "\"review\"", "\"quarantine_candidate\"", 1),
		strings.Replace(string(baseline), "\"php.dynamic-request\"", "\"javascript.dynamic-input\"", 1),
		strings.Replace(string(baseline), "\"id\": \"php.dynamic-request\"", "\"rawEvidence\":true,\"id\":\"php.dynamic-request\"", 1),
		string(baseline) + "{}",
	}
	for index, input := range invalid {
		if _, err := Compile([]byte(input)); err == nil {
			t.Errorf("invalid rule pack %d accepted", index)
		}
	}
	for _, expression := range []string{"(", "x*", strings.Repeat("x", 513)} {
		pack := ruleSet{SchemaVersion: 1, Version: "1.0.0", Rules: []rule{
			{ID: "test.rule", Kind: "pattern", Languages: []string{"php"}, Category: "malware", Severity: "low",
				Confidence: "low", Action: "review", Evidence: "test", Signals: []string{expression}},
		}}
		input, err := json.Marshal(pack)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Compile(input); err == nil {
			t.Error("invalid regular expression accepted")
		}
	}
}

func TestExactHashActionRequiresStrongEvidence(t *testing.T) {
	const source = "separate benign signature fixture"
	digest := sha256.Sum256([]byte(source))
	signature := rule{ID: "test.sha256", Kind: "sha256", Category: "malware", Severity: "high",
		Confidence: "high", Action: "quarantine_candidate", Evidence: "test_signature", Hash: hex.EncodeToString(digest[:])}
	pack := ruleSet{SchemaVersion: 1, Version: "2.0.0", Rules: []rule{signature}}
	input, err := json.Marshal(pack)
	if err != nil {
		t.Fatal(err)
	}
	engine, err := Compile(input)
	if err != nil {
		t.Fatal(err)
	}
	result := engine.NewRun().Finish(signature.Hash, false)
	if len(result.Findings) != 1 || result.Findings[0].Action != "quarantine_candidate" {
		t.Fatalf("exact match did not emit its policy category: %+v", result)
	}
	changed := sha256.Sum256([]byte(source + "\n"))
	if result := engine.NewRun().Finish(hex.EncodeToString(changed[:]), false); len(result.Findings) != 0 {
		t.Fatal("exact signature matched changed content")
	}
	pack.Rules[0].Confidence = "medium"
	input, err = json.Marshal(pack)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = Compile(input); err == nil {
		t.Fatal("medium-confidence signature accepted as a quarantine candidate")
	}
}
