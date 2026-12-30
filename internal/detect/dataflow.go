package detect

import (
	"bytes"
	"regexp"
	"strings"
)

// The data-flow pass is deliberately bounded and token-level rather than a full parser.
// It tracks simple assignments and aliases of request/CLI input within a file and reports
// when a tainted identifier reaches a dangerous sink outside the nearby-line window rules.
const dataflowTaintWindow = 200

var dataflowAssignments = map[string]*regexp.Regexp{
	"php":        regexp.MustCompile(`^\s*(\$[A-Za-z_][A-Za-z0-9_]*)\s*=(.*)$`),
	"javascript": regexp.MustCompile(`^\s*(?:(?:const|let|var)\s+)?([A-Za-z_$][A-Za-z0-9_$]*)\s*=(.*)$`),
	"typescript": regexp.MustCompile(`^\s*(?:(?:const|let|var)\s+)?([A-Za-z_$][A-Za-z0-9_$]*)\s*=(.*)$`),
	"python":     regexp.MustCompile(`^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=(.*)$`),
}

var dataflowSources = map[string]*regexp.Regexp{
	"php":        regexp.MustCompile(`\$(?:_GET|_POST|_REQUEST|_COOKIE|_FILES|_SERVER)\b`),
	"javascript": regexp.MustCompile(`\b(?:req(?:uest)?\.(?:query|body|params|headers|cookies)|process\.argv|location\.search)\b`),
	"typescript": regexp.MustCompile(`\b(?:req(?:uest)?\.(?:query|body|params|headers|cookies)|process\.argv|location\.search)\b`),
	"python":     regexp.MustCompile(`\b(?:input\s*\(|sys\.argv\b|request\.(?:args|form|data|json|values|files)\b|os\.environ\b)`),
}

type dataflowTaint map[string]int

func isIdentByte(value byte) bool {
	return value >= 'a' && value <= 'z' || value >= 'A' && value <= 'Z' ||
		value >= '0' && value <= '9' || value == '_' || value == '$'
}

func lineUsesTainted(line string, taint dataflowTaint, number int) bool {
	for variable, assigned := range taint {
		if number-assigned > dataflowTaintWindow {
			delete(taint, variable)
			continue
		}
		for offset := 0; offset < len(line); {
			index := strings.Index(line[offset:], variable)
			if index < 0 {
				break
			}
			index += offset
			end := index + len(variable)
			beforeOK := index == 0 || !isIdentByte(line[index-1])
			afterOK := end == len(line) || !isIdentByte(line[end])
			if beforeOK && afterOK {
				return true
			}
			offset = index + 1
		}
	}
	return false
}

func (r *Run) matchDataflow(rules []compiledRule, line []byte, language string, member, number int, taint dataflowTaint) {
	if taint == nil {
		return
	}
	trimmed := bytes.TrimSpace(line)
	if len(trimmed) == 0 || bytes.HasPrefix(trimmed, []byte("//")) || bytes.HasPrefix(trimmed, []byte("/*")) ||
		((language == "php" || language == "python") && trimmed[0] == '#') {
		return
	}
	text := string(trimmed)
	if language == "php" {
		text = strings.TrimSpace(strings.TrimPrefix(text, "<?php"))
	}
	// Evaluate sinks against taint established on earlier lines before updating aliases on this line.
	for i := range rules {
		rule := rules[i]
		if rule.Kind != "dataflow" || (rule.Languages[0] != "all" && !containsString(rule.Languages, language)) {
			continue
		}
		if rule.patterns[0].Match(line) && lineUsesTainted(text, taint, number) {
			r.record(rule.rule, member, number)
		}
	}
	assignment := dataflowAssignments[language]
	source := dataflowSources[language]
	if assignment == nil || source == nil {
		return
	}
	match := assignment.FindStringSubmatch(text)
	if match == nil {
		return
	}
	variable, rhs := match[1], match[2]
	if source.MatchString(rhs) || lineUsesTainted(rhs, taint, number) {
		taint[variable] = number
	} else {
		delete(taint, variable)
	}
	if len(taint) > 256 {
		for key := range taint {
			delete(taint, key)
		}
	}
}

func containsString(list []string, value string) bool {
	for _, item := range list {
		if item == value {
			return true
		}
	}
	return false
}
