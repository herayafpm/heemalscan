//go:build linux && (amd64 || arm64)

package agentclient

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/herayafpm/heemalscan/internal/detect"
	"github.com/herayafpm/heemalscan/internal/filepipe"
	"github.com/herayafpm/heemalscan/internal/targetpath"
	"github.com/herayafpm/heemalscan/internal/workerbox"
)

//go:embed testdata/detection-corpus.json
var corpusManifest []byte

//go:embed testdata/detection-corpus-policy.json
var corpusPolicy []byte

type corpusFixture struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Label     string `json:"label"`
	Note      string `json:"note"`
	Text      string `json:"text"`
	PrefixHex string `json:"prefix_hex"`
	Suffix    string `json:"suffix"`
	Repeat    struct {
		Text  string `json:"text"`
		Count int    `json:"count"`
	} `json:"repeat"`
	Members []struct {
		Name string `json:"name"`
		Text string `json:"text"`
	} `json:"members"`
	EntriesLimit   int      `json:"entries_limit"`
	MediaType      string   `json:"media_type"`
	Status         string   `json:"status"`
	Reason         string   `json:"reason"`
	AnalysisStatus string   `json:"analysis_status"`
	AnalysisReason string   `json:"analysis_reason"`
	FindingMember  int      `json:"finding_member"`
	Findings       []string `json:"findings"`
	Quarantine     string   `json:"quarantine"`
}

func (f corpusFixture) content(t *testing.T) []byte {
	t.Helper()
	if len(f.Members) == 0 {
		prefix, err := hex.DecodeString(f.PrefixHex)
		if err != nil || f.Repeat.Count < 0 || f.Repeat.Count > 1024 {
			t.Fatalf("fixture %s: invalid content recipe", f.ID)
		}
		return append(prefix, f.Text+strings.Repeat(f.Repeat.Text, f.Repeat.Count)+f.Suffix...)
	}
	var data bytes.Buffer
	switch filepath.Ext(f.Name) {
	case ".zip":
		archive := zip.NewWriter(&data)
		for _, member := range f.Members {
			file, err := archive.Create(member.Name)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := io.WriteString(file, member.Text); err != nil {
				t.Fatal(err)
			}
		}
		if err := archive.Close(); err != nil {
			t.Fatal(err)
		}
	case ".tar":
		archive := tar.NewWriter(&data)
		for _, member := range f.Members {
			if err := archive.WriteHeader(&tar.Header{Name: member.Name, Size: int64(len(member.Text)), Mode: 0444}); err != nil {
				t.Fatal(err)
			}
			if _, err := io.WriteString(archive, member.Text); err != nil {
				t.Fatal(err)
			}
		}
		if err := archive.Close(); err != nil {
			t.Fatal(err)
		}
	default:
		t.Fatalf("fixture %s: unsupported archive recipe", f.ID)
	}
	return data.Bytes()
}

type corpusScore struct {
	full, partial, unsupported, other int
	tp, tn                            int
	fp, fn                            []string
}

func (s *corpusScore) observe(f corpusFixture, result filepipe.Result) {
	switch {
	case result.Status == "inspected" && result.Analysis != nil && result.Analysis.Status == "analyzed":
		s.full++
	case result.Status == "unsupported" || result.Analysis != nil && result.Analysis.Status == "unsupported":
		s.unsupported++
	case result.Status == "partial" || result.Analysis != nil && result.Analysis.Status == "partial":
		s.partial++
	default:
		s.other++
	}
	alert := result.Analysis != nil && len(result.Analysis.Findings) > 0
	switch {
	case f.Label == "signal" && alert:
		s.tp++
	case f.Label == "signal":
		s.fn = append(s.fn, f.ID)
	case alert:
		s.fp = append(s.fp, f.ID)
	case result.Status == "inspected" && result.Analysis != nil && result.Analysis.Status == "analyzed":
		s.tn++
	}
}

func (s corpusScore) report(t *testing.T, version string) {
	t.Helper()
	ratio := func(n, d int) string {
		if d == 0 {
			return "n/a"
		}
		return fmt.Sprintf("%d/%d (%.1f%%)", n, d, 100*float64(n)/float64(d))
	}
	t.Logf("rules=%s coverage full=%d partial=%d unsupported=%d other=%d; TP=%d TN=%d FP=%d %v FN=%d %v; precision=%s recall=%s",
		version, s.full, s.partial, s.unsupported, s.other, s.tp, s.tn, len(s.fp), s.fp, len(s.fn), s.fn,
		ratio(s.tp, s.tp+len(s.fp)), ratio(s.tp, s.tp+len(s.fn)))
}

func TestDetectionCorpus(t *testing.T) {
	var corpus struct {
		Tuning     []corpusFixture `json:"tuning"`
		Evaluation []corpusFixture `json:"evaluation"`
		Policy     []corpusFixture `json:"policy"`
	}
	d := json.NewDecoder(bytes.NewReader(corpusManifest))
	d.DisallowUnknownFields()
	if err := d.Decode(&corpus); err != nil || d.Decode(new(any)) != io.EOF {
		t.Fatalf("invalid corpus manifest: %v", err)
	}
	baseline, err := detect.Default()
	if err != nil {
		t.Fatal(err)
	}
	policy, err := detect.Compile(corpusPolicy)
	if err != nil {
		t.Fatal(err)
	}
	worker := workerbox.Options{
		Binary: os.Getenv("HEEMALSCAN_TEST_WORKER_BIN"), Cgroup: os.Getenv("HEEMALSCAN_TEST_CGROUP_PARENT"),
		UID: 65534, GID: 65534, CPUPercent: 100, MemoryMiB: 128, Timeout: 5 * time.Second, DiskGiB: 1, DiskPercent: 1,
	}
	if (worker.Binary == "") != (worker.Cgroup == "") {
		t.Fatal("both worker and cgroup test paths are required for sandbox inspection")
	}
	if worker.Binary == "" {
		t.Log("sandbox test paths absent; running stream inspection only")
	}
	seen := map[[32]byte]string{}
	for _, split := range []struct {
		name     string
		fixtures []corpusFixture
		engine   *detect.Engine
		rules    []byte
	}{
		{"tuning", corpus.Tuning, baseline, nil},
		{"evaluation", corpus.Evaluation, baseline, nil},
		{"policy", corpus.Policy, policy, corpusPolicy},
	} {
		t.Run(split.name, func(t *testing.T) {
			if len(split.fixtures) == 0 {
				t.Fatal("empty corpus split")
			}
			var score corpusScore
			ids := map[string]bool{}
			for _, f := range split.fixtures {
				if f.ID == "" || ids[f.ID] || !targetpath.Relative(f.Name) || filepath.Base(f.Name) != f.Name ||
					(f.Label != "clean" && f.Label != "signal") || (f.Label == "clean" && f.Quarantine != "") ||
					(split.name != "policy" && f.Quarantine != "") {
					t.Fatalf("invalid fixture metadata: %s", f.ID)
				}
				ids[f.ID] = true
				t.Run(f.ID, func(t *testing.T) {
					payload := f.content(t)
					digest := sha256.Sum256(payload)
					payloads := [][32]byte{digest}
					for _, member := range f.Members {
						payloads = append(payloads, sha256.Sum256([]byte(member.Text)))
					}
					for _, hash := range payloads {
						if previous, ok := seen[hash]; ok && previous != split.name {
							t.Fatalf("content duplicated across %s and %s", previous, split.name)
						}
						seen[hash] = split.name
					}
					limits := filepipe.Limits{FileMiB: 1, ExpandedMiB: 2, Entries: 10, Depth: 2}
					if f.EntriesLimit != 0 {
						limits.Entries = f.EntriesLimit
					}
					result := filepipe.InspectWithRules(bytes.NewReader(payload), int64(len(payload)), limits, f.Name, split.engine)
					if split.name == "evaluation" {
						score.observe(f, result)
					}
					f.check(t, result, split.engine.Version(), hex.EncodeToString(digest[:]))
					if worker.Binary != "" {
						options := worker
						options.Rules = split.rules
						exerciseCorpusWorker(t, f.Name, payload, limits, options, result)
					}
				})
			}
			if split.name == "evaluation" {
				score.report(t, split.engine.Version())
			}
		})
	}
}

func (f corpusFixture) check(t *testing.T, result filepipe.Result, version, digest string) {
	t.Helper()
	status, analysisStatus := f.Status, f.AnalysisStatus
	if status == "" {
		status = "inspected"
	}
	if analysisStatus == "" {
		analysisStatus = "analyzed"
	}
	if result.Status != status || result.Reason != f.Reason || result.SHA256 != digest ||
		(f.MediaType != "" && result.Type != f.MediaType) {
		t.Errorf("inspection status=%s reason=%s media=%s hash matched=%t", result.Status, result.Reason, result.Type, result.SHA256 == digest)
	}
	if result.Analysis == nil {
		t.Fatal("analysis missing")
	}
	analysis := result.Analysis
	wantReasons := []string(nil)
	if f.AnalysisReason != "" {
		wantReasons = []string{f.AnalysisReason}
	}
	if analysis.RuleSetVersion != version || analysis.Status != analysisStatus || !slices.Equal(analysis.Reasons, wantReasons) {
		t.Errorf("analysis version=%s status=%s reasons=%v", analysis.RuleSetVersion, analysis.Status, analysis.Reasons)
	}
	var findings []string
	for _, finding := range analysis.Findings {
		findings = append(findings, finding.RuleID+"/"+finding.Action)
		if finding.Evidence.Member != f.FindingMember || (finding.Action == "notify" && !finding.Evidence.Redacted) {
			t.Errorf("unexpected evidence metadata for %s", finding.RuleID)
		}
	}
	want := slices.Clone(f.Findings)
	slices.Sort(findings)
	slices.Sort(want)
	if !slices.Equal(findings, want) {
		t.Errorf("findings=%v; expected %v", findings, want)
	}
	classificationDiffers := (f.Label == "signal") != (len(want) > 0)
	if classificationDiffers && f.Note == "" {
		t.Error("document why ground truth and expected findings differ")
	}
	if got := quarantineRule(result); got != f.Quarantine {
		t.Errorf("quarantine eligibility=%q; expected %q", got, f.Quarantine)
	}
}

func exerciseCorpusWorker(t *testing.T, name string, payload []byte, limits filepipe.Limits, options workerbox.Options, want filepipe.Result) {
	t.Helper()
	options.DiskPath = t.TempDir()
	if err := os.Chmod(options.DiskPath, 0755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(options.DiskPath, name)
	if err := os.WriteFile(path, payload, 0444); err != nil {
		t.Fatal(err)
	}
	root, _, err := targetpath.OpenRoot(options.DiskPath)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	got, err := workerbox.InspectFile(t.Context(), root, options, name, limits)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("sandbox file inspection differs: %+v, error=%v", got, err)
	}
	got, err = workerbox.InspectUpload(t.Context(), file, options, name, limits)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("sandbox upload inspection differs: %+v, error=%v", got, err)
	}
}
