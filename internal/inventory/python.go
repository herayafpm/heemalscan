package inventory

import (
	"bufio"
	"bytes"
	"net/mail"
	"regexp"
	"strings"
)

var pinnedRequirement = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[A-Za-z0-9._, -]+\])?\s*==\s*([^\s]+)(.*)$`)
var requirementHash = regexp.MustCompile(`^--hash=(?:sha256:[a-fA-F0-9]{64}|sha384:[a-fA-F0-9]{96}|sha512:[a-fA-F0-9]{128})$`)

func (c *collector) requirements(data []byte, location string) {
	scanner := bufio.NewScanner(bytes.NewReader(data))
	var continued strings.Builder
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if offset := strings.IndexFunc(line, func(r rune) bool { return r == '#' }); offset >= 0 &&
			(offset == 0 || line[offset-1] == ' ' || line[offset-1] == '\t') {
			line = strings.TrimSpace(line[:offset])
		}
		if line == "" {
			continue
		}
		if prefix, more := strings.CutSuffix(line, "\\"); more {
			continued.WriteString(prefix)
			continued.WriteByte(' ')
			if continued.Len() > 64*1024 {
				c.issue("metadata_limit")
				return
			}
			continue
		}
		if continued.Len() > 0 {
			continued.WriteString(line)
			line = continued.String()
			continued.Reset()
		}
		c.requirement(line, location)
	}
	if scanner.Err() != nil || continued.Len() > 0 {
		c.issue("invalid_metadata")
	}
}

func (c *collector) requirement(line, location string) {
	switch {
	case strings.HasPrefix(line, "-r") || strings.HasPrefix(line, "--requirement") ||
		strings.HasPrefix(line, "-c") || strings.HasPrefix(line, "--constraint"):
		c.issue("requirements_include")
	case strings.Contains(line, ";"):
		c.issue("conditional_requirement")
	case strings.Contains(line, "://") || strings.Contains(line, " @ ") || strings.HasPrefix(line, "-e") || localReference(line):
		c.issue("local_dependency")
	default:
		tokens := pinnedRequirement.FindStringSubmatch(line)
		if len(tokens) != 4 || !pythonName.MatchString(tokens[1]) || !pythonVersion.MatchString(tokens[2]) {
			c.issue("unpinned_version")
			return
		}
		for _, option := range strings.Fields(tokens[3]) {
			if !requirementHash.MatchString(option) {
				c.issue("unsupported_format")
				return
			}
		}
		c.add("PyPI", normalizedPythonName(tokens[1]), tokens[2], "declared", location, "unknown")
	}
}

func (c *collector) distInfo(data []byte, location string) {
	message, err := mail.ReadMessage(bytes.NewReader(data))
	if err != nil || len(message.Header["Name"]) != 1 || len(message.Header["Version"]) != 1 ||
		message.Header.Get("Metadata-Version") == "" || !pythonName.MatchString(message.Header.Get("Name")) {
		c.issue("invalid_metadata")
		return
	}
	c.add("PyPI", normalizedPythonName(message.Header.Get("Name")), message.Header.Get("Version"), "installed", location, "unknown")
}
