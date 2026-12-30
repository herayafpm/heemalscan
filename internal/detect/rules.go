// Package detect compiles trusted local rules and reports bounded, redacted findings.
package detect

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"sync"
)

//go:embed baseline.json
var baseline []byte

var loadDefault = sync.OnceValues(func() (*Engine, error) { return Compile(baseline) })

const MaxRuleSetBytes = 256 * 1024

func Default() (*Engine, error) { return loadDefault() }

type ruleSet struct {
	SchemaVersion int    `json:"schema_version"`
	Version       string `json:"version"`
	Rules         []rule `json:"rules"`
}

type rule struct {
	ID         string   `json:"id"`
	Kind       string   `json:"kind"`
	Languages  []string `json:"languages,omitempty"`
	Category   string   `json:"category"`
	Severity   string   `json:"severity"`
	Confidence string   `json:"confidence"`
	Action     string   `json:"action"`
	Evidence   string   `json:"evidence"`
	Signals    []string `json:"all_of,omitempty"`
	Hash       string   `json:"sha256,omitempty"`
	// Window adalah jumlah baris berurutan tempat seluruh sinyal boleh tersebar. Nilai 0 atau 1
	// berarti satu baris, sama dengan perilaku paket lama.
	Window int `json:"window,omitempty"`
}

// MaxWindow membatasi jendela lintas baris agar sinyal yang berjauhan tidak digabung.
const MaxWindow = 8

type compiledRule struct {
	rule
	patterns []*regexp.Regexp
	window   int
}

type Engine struct {
	version string
	text    []compiledRule
	hashes  map[string][]rule
}

func (e *Engine) Version() string { return e.version }

var (
	codePattern    = regexp.MustCompile(`^[a-z][a-z0-9_.-]{0,63}$`)
	versionPattern = regexp.MustCompile(`^[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}$`)
	shaPattern     = regexp.MustCompile(`^[a-f0-9]{64}$`)
)

func Compile(input []byte) (*Engine, error) {
	if len(input) == 0 || len(input) > MaxRuleSetBytes {
		return nil, errors.New("ukuran paket aturan tidak valid")
	}
	decoder := json.NewDecoder(bytes.NewReader(input))
	decoder.DisallowUnknownFields()
	var pack ruleSet
	if decoder.Decode(&pack) != nil || decoder.Decode(new(any)) != io.EOF || pack.SchemaVersion != 1 ||
		!versionPattern.MatchString(pack.Version) || len(pack.Rules) < 1 || len(pack.Rules) > 128 {
		return nil, errors.New("skema atau versi paket aturan tidak valid")
	}
	engine := &Engine{version: pack.Version, hashes: make(map[string][]rule)}
	slices.SortFunc(pack.Rules, func(a, b rule) int { return strings.Compare(a.ID, b.ID) })
	for index, rule := range pack.Rules {
		if !validMetadata(rule) || (index > 0 && pack.Rules[index-1].ID == rule.ID) {
			return nil, fmt.Errorf("metadata aturan %d tidak valid", index+1)
		}
		if rule.Kind == "sha256" {
			if !shaPattern.MatchString(rule.Hash) || len(rule.Signals) != 0 || len(rule.Languages) != 0 || rule.Window != 0 {
				return nil, fmt.Errorf("signature aturan %s tidak valid", rule.ID)
			}
			engine.hashes[rule.Hash] = append(engine.hashes[rule.Hash], rule)
			continue
		}
		if rule.Hash != "" || len(rule.Signals) < 1 || len(rule.Signals) > 4 || !validLanguages(rule.Languages) ||
			(rule.Kind == "pattern" && rule.Confidence == "high" && len(rule.Signals) < 2) ||
			(rule.Kind == "dataflow" && (len(rule.Signals) != 1 || rule.Window != 0 || rule.Languages[0] == "all")) {
			return nil, fmt.Errorf("cakupan atau sinyal aturan %s tidak valid", rule.ID)
		}
		// Jendela hanya bermakna untuk aturan pola dengan beberapa sinyal. Keyakinan tinggi tetap
		// mensyaratkan satu baris karena sinyal yang berjauhan lebih mudah muncul secara kebetulan.
		if rule.Window < 0 || rule.Window > MaxWindow || (rule.Window > 1 &&
			(rule.Kind != "pattern" || len(rule.Signals) < 2 || rule.Confidence == "high")) {
			return nil, fmt.Errorf("jendela aturan %s tidak valid", rule.ID)
		}
		compiled := compiledRule{rule: rule, window: max(rule.Window, 1)}
		seen := make(map[string]bool)
		for _, expression := range rule.Signals {
			if len(expression) > 512 || seen[expression] {
				return nil, fmt.Errorf("ekspresi aturan %s tidak valid", rule.ID)
			}
			re, err := regexp.Compile(expression)
			if err != nil || re.MatchString("") {
				return nil, fmt.Errorf("ekspresi aturan %s tidak valid", rule.ID)
			}
			seen[expression] = true
			compiled.patterns = append(compiled.patterns, re)
		}
		engine.text = append(engine.text, compiled)
	}
	return engine, nil
}

func validMetadata(r rule) bool {
	if !codePattern.MatchString(r.ID) || !codePattern.MatchString(r.Evidence) ||
		!slices.Contains([]string{"low", "medium", "high", "critical"}, r.Severity) ||
		!slices.Contains([]string{"low", "medium", "high"}, r.Confidence) {
		return false
	}
	switch r.Kind {
	case "pattern":
		return (r.Category == "backdoor" || r.Category == "malware") && r.Action == "review"
	case "dataflow":
		return r.Category == "backdoor" && r.Action == "review" &&
			(r.Severity == "high" || r.Severity == "medium") && (r.Confidence == "medium" || r.Confidence == "low")
	case "obfuscation":
		return r.Category == "obfuscation" && r.Action == "review" && r.Confidence == "low" &&
			(r.Severity == "low" || r.Severity == "medium")
	case "secret":
		return r.Category == "secret" && r.Action == "notify"
	case "sha256":
		return (r.Category == "malware" || r.Category == "backdoor" || r.Category == "diagnostic") &&
			(r.Action == "review" || (r.Action == "quarantine_candidate" && r.Category != "diagnostic" &&
				r.Confidence == "high" && slices.Contains([]string{"high", "critical"}, r.Severity)))
	default:
		return false
	}
}

func validLanguages(list []string) bool {
	if len(list) == 0 || len(list) > 4 {
		return false
	}
	seen := make(map[string]bool)
	for _, language := range list {
		if !slices.Contains([]string{"all", "php", "javascript", "typescript", "python"}, language) || seen[language] {
			return false
		}
		seen[language] = true
	}
	return !seen["all"] || len(list) == 1
}
