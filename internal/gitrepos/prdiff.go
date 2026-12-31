package gitrepos

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/herayafpm/heemalscan/internal/buildinfo"
)

const maxPRDiffBytes = 4 << 20

var hunkHeader = regexp.MustCompile(`^@@ -([0-9]+)(?:,[0-9]+)? \+([0-9]+)(?:,[0-9]+)? @@`)

type prDiffLine struct {
	Path     string
	Line     int
	Old      bool
	LineType string
	Text     string
}

type prDiffIndex struct {
	newLines map[string]map[int]prDiffLine
	oldLines map[string]map[int]prDiffLine
}

func newPRDiffIndex() *prDiffIndex {
	return &prDiffIndex{newLines: map[string]map[int]prDiffLine{}, oldLines: map[string]map[int]prDiffLine{}}
}

func (d *prDiffIndex) add(path string, line int, old bool, lineType, text string) {
	if path == "" || line < 1 {
		return
	}
	target := d.newLines
	if old {
		target = d.oldLines
	}
	if target[path] == nil {
		target[path] = map[int]prDiffLine{}
	}
	target[path][line] = prDiffLine{Path: path, Line: line, Old: old, LineType: lineType, Text: text}
}

// position returns an inline-comment position only when the finding line is part of the PR diff.
func (d *prDiffIndex) position(path string, line int) (prDiffLine, bool) {
	if d == nil || path == "" || line < 1 {
		return prDiffLine{}, false
	}
	if item, ok := d.newLines[path][line]; ok {
		return item, true
	}
	item, ok := d.oldLines[path][line]
	return item, ok
}

func diffHeaderPath(raw, prefix string) string {
	value := strings.TrimSpace(strings.SplitN(raw, "\t", 2)[0])
	if value == "/dev/null" {
		return ""
	}
	if strings.HasPrefix(value, `"`) {
		if unquoted, err := strconv.Unquote(value); err == nil {
			value = unquoted
		}
	}
	value = strings.TrimPrefix(value, prefix)
	value = strings.TrimPrefix(value, "./")
	return value
}

func parseUnifiedDiff(data []byte) *prDiffIndex {
	index := newPRDiffIndex()
	oldPath, newPath := "", ""
	oldLine, newLine := 0, 0
	inHunk := false
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 64*1024), 1<<20)
	for scanner.Scan() {
		line := strings.TrimSuffix(scanner.Text(), "\r")
		switch {
		case strings.HasPrefix(line, "diff --git "):
			inHunk, oldPath, newPath = false, "", ""
		case !inHunk && strings.HasPrefix(line, "--- "):
			oldPath = diffHeaderPath(strings.TrimPrefix(line, "--- "), "a/")
		case !inHunk && strings.HasPrefix(line, "+++ "):
			newPath = diffHeaderPath(strings.TrimPrefix(line, "+++ "), "b/")
		case strings.HasPrefix(line, "@@ "):
			match := hunkHeader.FindStringSubmatch(line)
			if match == nil {
				inHunk = false
				continue
			}
			oldLine, _ = strconv.Atoi(match[1])
			newLine, _ = strconv.Atoi(match[2])
			inHunk = true
		case inHunk && strings.HasPrefix(line, "+"):
			index.add(newPath, newLine, false, "ADDED", strings.TrimPrefix(line, "+"))
			newLine++
		case inHunk && strings.HasPrefix(line, "-"):
			index.add(oldPath, oldLine, true, "REMOVED", strings.TrimPrefix(line, "-"))
			oldLine++
		case inHunk && strings.HasPrefix(line, " "):
			content := strings.TrimPrefix(line, " ")
			index.add(newPath, newLine, false, "CONTEXT", content)
			index.add(oldPath, oldLine, true, "CONTEXT", content)
			oldLine++
			newLine++
		}
	}
	return index
}

func parseUnifiedHunk(diff, oldPath, newPath string) *prDiffIndex {
	var body strings.Builder
	body.WriteString("--- a/")
	body.WriteString(oldPath)
	body.WriteString("\n+++ b/")
	body.WriteString(newPath)
	body.WriteString("\n")
	body.WriteString(diff)
	return parseUnifiedDiff([]byte(body.String()))
}

func mergeDiffIndex(destination, source *prDiffIndex) {
	for path, lines := range source.newLines {
		for line, item := range lines {
			destination.add(path, line, false, item.LineType, item.Text)
		}
	}
	for path, lines := range source.oldLines {
		for line, item := range lines {
			destination.add(path, line, true, item.LineType, item.Text)
		}
	}
}

func suggestedLockfileLine(text string, finding gitPRFinding) (string, bool) {
	if finding.PackageName == "" || finding.PackageVersion == "" || finding.FixedVersion == "" {
		return "", false
	}
	if !strings.Contains(strings.ToLower(text), strings.ToLower(finding.PackageName)) {
		return "", false
	}
	if !strings.Contains(text, finding.PackageVersion) {
		return "", false
	}
	updated := strings.ReplaceAll(text, finding.PackageVersion, finding.FixedVersion)
	if updated == text || strings.ContainsAny(updated, "\r\n") {
		return "", false
	}
	return updated, true
}

// suggestionPosition selects a hunk line containing the vulnerable lockfile entry when possible,
// so GitHub can render a suggested change. Otherwise it falls back to the finding position.
func (d *prDiffIndex) suggestionPosition(finding gitPRFinding) (prDiffLine, bool, string) {
	if d == nil {
		return prDiffLine{}, false, ""
	}
	if finding.FixedVersion != "" && finding.PackageName != "" && finding.PackageVersion != "" {
		lines := d.newLines[finding.Path]
		keys := make([]int, 0, len(lines))
		for line := range lines {
			keys = append(keys, line)
		}
		sort.Ints(keys)
		for _, line := range keys {
			item := lines[line]
			if updated, ok := suggestedLockfileLine(item.Text, finding); ok {
				return item, true, updated
			}
		}
	}
	position, ok := d.position(finding.Path, finding.Line)
	return position, ok, ""
}

func hasInlineCandidates(report gitPRReport) bool {
	for _, finding := range report.Findings {
		if finding.Line > 0 && finding.Path != "" {
			return true
		}
	}
	return false
}

func doRawRequest(ctx context.Context, client *http.Client, endpoint string,
	headers map[string]string) ([]byte, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, errors.New("pr_request_invalid")
	}
	for key, value := range headers {
		request.Header.Set(key, value)
	}
	response, err := client.Do(request)
	if err != nil {
		return nil, errors.New("pr_request_failed")
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, maxPRDiffBytes+1))
	if err != nil {
		return nil, errors.New("pr_response_unreadable")
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return nil, errors.New("pr_api_status")
	}
	if len(data) > maxPRDiffBytes {
		return nil, errors.New("pr_diff_too_large")
	}
	return data, nil
}

func (s *Service) fetchGitLabDiff(ctx context.Context, client *http.Client, token string,
	report gitPRReport, base string, headers map[string]string) (*prDiffIndex, error) {
	project := url.PathEscape(report.Target.ProjectPath)
	data, err := doRawRequest(ctx, client,
		base+"/projects/"+project+"/merge_requests/"+strconv.Itoa(report.PullRequest)+"/changes", headers)
	if err != nil {
		return nil, err
	}
	var payload struct {
		Changes []struct {
			OldPath string `json:"old_path"`
			NewPath string `json:"new_path"`
			Diff    string `json:"diff"`
		} `json:"changes"`
	}
	if err := json.Unmarshal(data, &payload); err != nil {
		return nil, errors.New("pr_response_invalid")
	}
	index := newPRDiffIndex()
	for _, change := range payload.Changes {
		if (change.OldPath == "" && change.NewPath == "") || change.Diff == "" {
			continue
		}
		oldPath, newPath := change.OldPath, change.NewPath
		mergeDiffIndex(index, parseUnifiedHunk(change.Diff, oldPath, newPath))
	}
	return index, nil
}

func (s *Service) fetchBitbucketServerDiff(ctx context.Context, client *http.Client,
	base, project, repository, token string, report gitPRReport) (*prDiffIndex, error) {
	headers := map[string]string{
		"Authorization": "Bearer " + token, "Accept": "application/json",
		"User-Agent": "HeemalScan/" + buildinfo.Current().Version,
	}
	endpoint := base + "/projects/" + project + "/repos/" + repository +
		"/pull-requests/" + strconv.Itoa(report.PullRequest) + "/diff"
	data, err := doRawRequest(ctx, client, endpoint, headers)
	if err != nil {
		return nil, err
	}
	return parseBitbucketServerDiff(data)
}

func parseBitbucketServerDiff(data []byte) (*prDiffIndex, error) {
	var payload struct {
		Diffs []struct {
			Source struct {
				ToString string `json:"toString"`
			} `json:"source"`
			Destination struct {
				ToString string `json:"toString"`
			} `json:"destination"`
			Hunks []struct {
				Segments []struct {
					Type  string `json:"type"`
					Lines []struct {
						Source      *int   `json:"source"`
						Destination *int   `json:"destination"`
						Line        string `json:"line"`
					} `json:"lines"`
				} `json:"segments"`
			} `json:"hunks"`
		} `json:"diffs"`
	}
	if err := json.Unmarshal(data, &payload); err != nil {
		return nil, errors.New("pr_response_invalid")
	}
	index := newPRDiffIndex()
	for _, diff := range payload.Diffs {
		destination := strings.TrimPrefix(diff.Destination.ToString, "/")
		source := strings.TrimPrefix(diff.Source.ToString, "/")
		path := destination
		if path == "" {
			path = source
		}
		for _, hunk := range diff.Hunks {
			for _, segment := range hunk.Segments {
				kind := strings.ToUpper(segment.Type)
				for _, line := range segment.Lines {
					switch kind {
					case "ADDED":
						if line.Destination != nil {
							index.add(path, *line.Destination, false, "ADDED", line.Line)
						}
					case "REMOVED":
						if line.Source != nil {
							index.add(path, *line.Source, true, "REMOVED", line.Line)
						}
					case "CONTEXT":
						if line.Destination != nil {
							index.add(path, *line.Destination, false, "CONTEXT", line.Line)
						}
						if line.Source != nil {
							index.add(path, *line.Source, true, "CONTEXT", line.Line)
						}
					}
				}
			}
		}
	}
	return index, nil
}

// fetchPRDiff returns the provider's unified/structured diff so inline comments are only
// attempted for lines that exist in a changed hunk. A fetch failure skips inline comments
// without failing the overall PR summary report.
func (s *Service) fetchPRDiff(ctx context.Context, client *http.Client, token string, report gitPRReport) (*prDiffIndex, error) {
	if !hasInlineCandidates(report) {
		return nil, nil
	}
	base := s.providerAPIBase(report.Target)
	switch report.Target.Provider {
	case providerGitHub:
		headers := githubHeaders(token)
		headers["Accept"] = "application/vnd.github.v3.diff"
		data, err := doRawRequest(ctx, client,
			base+"/repos/"+url.PathEscape(report.Target.Owner)+"/"+url.PathEscape(report.Target.Repo)+
				"/pulls/"+strconv.Itoa(report.PullRequest), headers)
		if err != nil {
			return nil, err
		}
		return parseUnifiedDiff(data), nil
	case providerGitLab:
		headers := map[string]string{
			"PRIVATE-TOKEN": token, "Accept": "application/json",
			"User-Agent": "HeemalScan/" + buildinfo.Current().Version,
		}
		return s.fetchGitLabDiff(ctx, client, token, report, base, headers)
	case providerBitbucket:
		repository := url.PathEscape(report.Target.Owner) + "/" + url.PathEscape(report.Target.Repo)
		headers := map[string]string{
			"Authorization": "Bearer " + token, "Accept": "application/json",
			"User-Agent": "HeemalScan/" + buildinfo.Current().Version,
		}
		data, err := doRawRequest(ctx, client,
			base+"/repositories/"+repository+"/pullrequests/"+strconv.Itoa(report.PullRequest)+"/diff", headers)
		if err != nil {
			return nil, err
		}
		return parseUnifiedDiff(data), nil
	case providerBitbucketServer:
		project := url.PathEscape(strings.ToUpper(report.Target.Owner))
		repository := url.PathEscape(report.Target.Repo)
		return s.fetchBitbucketServerDiff(ctx, client, base, project, repository, token, report)
	default:
		return nil, errors.New("unsupported_provider")
	}
}
