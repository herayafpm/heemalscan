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

var dataflowSanitizers = map[string]*regexp.Regexp{
	"php":        regexp.MustCompile(`^\s*(?:\(\s*(?:int|integer|float|double|bool|boolean)\s*\)|(?:intval|floatval|boolval)\s*\()`),
	"javascript": regexp.MustCompile(`^\s*(?:Number|parseInt|parseFloat|Boolean)\s*\(`),
	"typescript": regexp.MustCompile(`^\s*(?:Number|parseInt|parseFloat|Boolean)\s*\(`),
	"python":     regexp.MustCompile(`^\s*(?:int|float|bool|str)\s*\(`),
}

func stripDataflowLine(text, language string) string {
	var out strings.Builder
	var quote byte
	escaped := false
	for i := 0; i < len(text); i++ {
		value := text[i]
		if quote != 0 {
			if escaped {
				escaped = false
				continue
			}
			if value == '\\' {
				escaped = true
				continue
			}
			if value == quote {
				quote = 0
			}
			continue
		}
		if value == '\'' || value == '"' || value == '`' {
			quote = value
			out.WriteString(`""`)
			continue
		}
		if language == "python" && value == '#' {
			break
		}
		if (language == "php" || language == "javascript" || language == "typescript") &&
			value == '/' && i+1 < len(text) && text[i+1] == '/' {
			break
		}
		if language == "php" && value == '#' {
			break
		}
		out.WriteByte(value)
	}
	return out.String()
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
			property := index > 0 && line[index-1] == '.'
			if beforeOK && afterOK && !property {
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
	text = stripDataflowLine(text, language)
	// Evaluate sinks against taint established on earlier lines before updating aliases on this line.
	for i := range rules {
		rule := rules[i]
		if rule.Kind != "dataflow" || (rule.Languages[0] != "all" && !containsString(rule.Languages, language)) {
			continue
		}
		if rule.patterns[0].MatchString(text) && lineUsesTainted(text, taint, number) {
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
	sanitizer := dataflowSanitizers[language]
	if (source.MatchString(rhs) || lineUsesTainted(rhs, taint, number)) &&
		(sanitizer == nil || !sanitizer.MatchString(rhs)) {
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
