package detect

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"hash"
	"io"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

const MaxFindings = 12
const maxLineBytes = 16 * 1024

type Finding struct {
	RuleID string `json:"rule_id"`
	// RuleVersion diisi bila temuan berasal dari sumber berversi sendiri, misalnya katalog signature.
	RuleVersion string   `json:"rule_version,omitempty"`
	Category    string   `json:"category"`
	Severity    string   `json:"severity"`
	Confidence  string   `json:"confidence"`
	Action      string   `json:"action"`
	Evidence    Evidence `json:"evidence"`
}

// Version mengembalikan versi sumber temuan; bila kosong, temuan berasal dari paket aturan hasil.
func (f Finding) Version(ruleSet string) string {
	if f.RuleVersion != "" {
		return f.RuleVersion
	}
	return ruleSet
}

type Evidence struct {
	Code     string `json:"code"`
	Member   int    `json:"archive_entry,omitempty"`
	Line     int    `json:"line,omitempty"`
	Redacted bool   `json:"redacted,omitempty"`
}

type Result struct {
	RuleSetVersion string    `json:"rule_set_version"`
	Status         string    `json:"status"`
	Reasons        []string  `json:"reasons,omitempty"`
	FilesAnalyzed  int       `json:"files_analyzed"`
	FilesSkipped   int       `json:"files_skipped"`
	Findings       []Finding `json:"findings"`
	Truncated      bool      `json:"findings_truncated,omitempty"`
}

type Run struct {
	engine      *Engine
	result      Result
	skippedType bool
	skippedLang bool
	skippedLine bool
	unknownText bool
}

func (e *Engine) NewRun() *Run {
	return &Run{engine: e, result: Result{RuleSetVersion: e.version, Findings: []Finding{}}}
}

// Scan visits a file stream once. Archive entry names are used to select rules
// but are never returned in findings.
func (r *Run) Scan(input *bufio.Reader, name, mediaType string, member int) error {
	var digest hash.Hash
	var source io.Reader = input
	if member != 0 && len(r.engine.hashes) > 0 {
		digest = sha256.New()
		source = io.TeeReader(input, digest)
	}
	if !strings.HasPrefix(mediaType, "text/") && mediaType != "application/json" && mediaType != "application/xml" {
		r.result.FilesSkipped++
		r.skippedType = true
		_, err := io.Copy(io.Discard, source)
		if err == nil && digest != nil {
			r.matchHash(hex.EncodeToString(digest.Sum(nil)), member)
		}
		return err
	}
	prefix, _ := input.Peek(512)
	language := classify(name, prefix)
	if language == "" {
		r.skippedLang = true
		r.result.FilesSkipped++
	} else {
		r.result.FilesAnalyzed++
	}
	var rules []compiledRule
	for _, rule := range r.engine.text {
		if rule.Languages[0] == "all" || slices.Contains(rule.Languages, language) {
			rules = append(rules, rule)
		}
	}
	var capture *flowCapture
	if language == "php" || language == "javascript" || language == "typescript" || language == "python" {
		capture = &flowCapture{limit: maxFlowBytes}
		source = io.TeeReader(source, capture)
	}
	err := r.scanLines(bufio.NewReaderSize(source, maxLineBytes), rules, language, member)
	if err == nil && capture != nil && capture.buf.Len() > 0 && !capture.truncated {
		analyzeFlow(language, capture.buf.String(), rules, member, r.record)
	}
	if err == nil && digest != nil {
		r.matchHash(hex.EncodeToString(digest.Sum(nil)), member)
	}
	return err
}

// window menyimpan sinyal yang cocok pada beberapa baris terakhir untuk satu aturan.
type window struct {
	masks []uint8
	next  int
}

func (w *window) push(mask uint8) uint8 {
	w.masks[w.next] = mask
	w.next = (w.next + 1) % len(w.masks)
	var seen uint8
	for _, m := range w.masks {
		seen |= m
	}
	return seen
}

func (r *Run) scanLines(input *bufio.Reader, rules []compiledRule, language string, member int) error {
	windows := make([]window, len(rules))
	for i, rule := range rules {
		if rule.window > 1 {
			windows[i].masks = make([]uint8, rule.window)
		}
	}
	taint := dataflowTaint{}
	skipping := false
	for number := 1; ; {
		line, err := input.ReadSlice('\n')
		if err == bufio.ErrBufferFull {
			skipping, r.skippedLine = true, true
			continue
		}
		if !skipping && len(line) != 0 {
			if utf8.Valid(line) && !bytes.ContainsRune(line, 0) {
				r.matchLine(line, rules, windows, language, member, number)
				r.matchDataflow(rules, line, language, member, number, taint)
			} else {
				r.unknownText = true
				r.matchLine(nil, rules, windows, language, member, number)
			}
		} else if skipping {
			// Baris yang terpotong tetap menempati jarak di jendela tanpa menyumbang sinyal.
			r.matchLine(nil, rules, windows, language, member, number)
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		skipping = false
		number++
	}
}

func (r *Run) matchLine(line []byte, rules []compiledRule, windows []window, language string, member, number int) {
	line = bytes.TrimSpace(line)
	comment := len(line) > 0 && (bytes.HasPrefix(line, []byte("//")) || bytes.HasPrefix(line, []byte("/*")) ||
		((language == "php" || language == "python") && line[0] == '#'))
	for i, rule := range rules {
		if rule.Kind == "dataflow" {
			continue
		}
		usable := len(line) > 0 && !(rule.Kind == "pattern" && comment)
		if rule.window <= 1 {
			if usable && allMatch(rule.patterns, line) {
				r.record(rule.rule, member, number)
			}
			continue
		}
		var mask uint8
		if usable {
			for j, pattern := range rule.patterns {
				if pattern.Match(line) {
					mask |= 1 << j
				}
			}
		}
		// Baris kosong dan komentar tetap dihitung sebagai jarak agar jendela tidak melebar.
		if windows[i].push(mask) == uint8(1<<len(rule.patterns))-1 {
			r.record(rule.rule, member, number)
		}
	}
}

func allMatch(patterns []*regexp.Regexp, line []byte) bool {
	for _, pattern := range patterns {
		if !pattern.Match(line) {
			return false
		}
	}
	return true
}

func (r *Run) matchHash(digest string, member int) {
	for _, rule := range r.engine.hashes[digest] {
		r.record(rule, member, 0)
	}
}

func (r *Run) record(rule rule, member, line int) {
	for _, previous := range r.result.Findings {
		if previous.RuleID == rule.ID && previous.Evidence.Member == member {
			return
		}
	}
	finding := Finding{
		RuleID: rule.ID, Category: rule.Category, Severity: rule.Severity, Confidence: rule.Confidence, Action: rule.Action,
		Evidence: Evidence{Code: rule.Evidence, Line: line, Member: member, Redacted: rule.Category == "secret"},
	}
	if len(r.result.Findings) < MaxFindings {
		r.result.Findings = append(r.result.Findings, finding)
		return
	}
	r.result.Truncated = true
	// Preserve stronger findings when many archive entries repeat a weak signal.
	weakest := len(r.result.Findings) - 1
	for index := weakest - 1; index >= 0; index-- {
		if rank(r.result.Findings[index]) < rank(r.result.Findings[weakest]) {
			weakest = index
		}
	}
	if rank(finding) > rank(r.result.Findings[weakest]) {
		r.result.Findings[weakest] = finding
	}
}

func rank(f Finding) int {
	impact := slices.Index([]string{"low", "medium", "high", "critical"}, f.Severity)
	confidence := slices.Index([]string{"low", "medium", "high"}, f.Confidence)
	return impact*3 + confidence
}

func (r *Run) Finish(digest string, incomplete bool) *Result {
	r.matchHash(digest, 0)
	result := &r.result
	slices.SortStableFunc(result.Findings, func(a, b Finding) int { return rank(b) - rank(a) })
	result.Status = "analyzed"
	for _, reason := range []struct {
		present bool
		code    string
	}{
		{incomplete, "inspection_incomplete"},
		{r.skippedType, "format_unsupported"},
		{r.skippedLang, "language_unsupported"},
		{r.skippedLine, "line_limit"},
		{r.unknownText, "text_encoding"},
		{result.Truncated, "finding_limit"},
	} {
		if reason.present {
			result.Reasons = append(result.Reasons, reason.code)
		}
	}
	if len(result.Reasons) > 0 {
		result.Status = "partial"
		if !incomplete && r.skippedType && !r.skippedLang && result.FilesAnalyzed == 0 {
			result.Status = "unsupported"
		}
	}
	return result
}

func classify(name string, prefix []byte) string {
	lower := strings.ToLower(path.Base(name))
	switch path.Ext(lower) {
	case ".php", ".php5", ".php7", ".php8", ".phtml":
		return "php"
	case ".js", ".mjs", ".cjs", ".jsx":
		return "javascript"
	case ".ts", ".mts", ".cts", ".tsx":
		return "typescript"
	case ".py", ".pyw", ".pyi":
		return "python"
	case ".env", ".txt", ".json", ".yaml", ".yml", ".toml", ".ini", ".conf":
		return "generic"
	}
	if strings.HasPrefix(lower, ".env.") {
		return "generic"
	}
	prefix = bytes.TrimPrefix(prefix, []byte{0xef, 0xbb, 0xbf})
	if bytes.Contains(bytes.ToLower(prefix), []byte("<?php")) {
		return "php"
	}
	if bytes.HasPrefix(prefix, []byte("#!")) {
		line, _, _ := bytes.Cut(prefix[2:], []byte("\n"))
		for _, word := range strings.Fields(string(line)) {
			switch path.Base(word) {
			case "python", "python2", "python3":
				return "python"
			case "node", "nodejs":
				return "javascript"
			case "php":
				return "php"
			}
		}
	}
	return ""
}
