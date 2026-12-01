package agentclient

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"time"

	"heemalscan.local/heemalscan/internal/agentlink"
	"heemalscan.local/heemalscan/internal/detect"
	"heemalscan.local/heemalscan/internal/filepipe"
	"heemalscan.local/heemalscan/internal/targetpath"
	"heemalscan.local/heemalscan/internal/targetwatch"
	"heemalscan.local/heemalscan/internal/workerbox"
)

type scanScope struct {
	approval approval
	limits   agentlink.WorkerLimits
	state    State
	rules    []byte
	// signatures dicocokkan di agent terhadap SHA-256 hasil worker dan tidak masuk kunci cache.
	signatures *detect.SignatureSet
}

func (p scanScope) stability() time.Duration {
	return time.Duration(p.limits.StabilitySeconds) * time.Second
}

func (p scanScope) valid() bool {
	limits := p.limits
	return limits.StabilitySeconds >= 1 && limits.StabilitySeconds <= 600 &&
		limits.ReconcileHours >= 1 && limits.ReconcileHours <= 720
}

func (s *Scanner) scanKey(scope scanScope, profile string) (string, error) {
	binary, err := targetpath.ExecutableStamp(s.options.Binary)
	if err != nil {
		return "", err
	}
	options := s.options
	// A delegated cgroup can move between systemd invocations without changing scan policy.
	options.Cgroup = ""
	// Version and file classification are also bound by the approved path and the worker artifact.
	input, err := json.Marshal(struct {
		Approval   approval
		Limits     agentlink.WorkerLimits
		Options    workerbox.Options
		Binary     targetpath.Stamp
		Profile    string
		RuleDigest [32]byte
	}{scope.approval, scope.limits, options, binary, profile, sha256.Sum256(scope.rules)})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(input)
	return hex.EncodeToString(sum[:]), nil
}

func (s *Scanner) ScanJob(ctx context.Context, state State, id, profile string) ScanOutcome {
	return s.scanTarget(ctx, state, id, profile, false)
}

func (s *Scanner) ScanScheduled(ctx context.Context, state State, id, profile string) ScanOutcome {
	return s.scanTarget(ctx, state, id, profile, true)
}

type timedScope struct {
	scope   scanScope
	expires time.Time
}

func (s *Scanner) scanTarget(ctx context.Context, state State, id, profile string, allowOffline bool) ScanOutcome {
	local, limits, reason := approvedScope(ctx, s.spool, state, id)
	scope := scanScope{approval: local, limits: limits, state: state}
	if allowOffline && reason == "temporary_unavailable" {
		if value, ok := s.trusted.Load(id); ok {
			previous := value.(timedScope)
			if time.Now().Before(previous.expires) {
				scope, reason = previous.scope, ""
				var cancel context.CancelFunc
				ctx, cancel = context.WithDeadline(ctx, previous.expires)
				defer cancel()
			}
		}
	}
	if reason != "" {
		if reason != "temporary_unavailable" {
			s.trusted.Delete(id)
		}
		return ScanOutcome{Status: "failed", Code: reason}
	}
	if !scope.valid() {
		return ScanOutcome{Status: "failed", Code: "temporary_unavailable"}
	}
	rules, err := s.spool.rulePayload(ctx, state)
	if err != nil {
		return ScanOutcome{Status: "failed", Code: "scan_incomplete"}
	}
	scope.rules = rules
	if scope.signatures, err = s.spool.signatureSet(ctx, state); err != nil {
		return ScanOutcome{Status: "failed", Code: "scan_incomplete"}
	}
	root, err := pinApproval(scope.approval, s.options.DiskPath)
	if err != nil {
		return ScanOutcome{Status: "failed", Code: "target_scope_invalid"}
	}
	defer root.Close()
	if err := s.probe(ctx, root, scope); err != nil {
		return ScanOutcome{Status: "failed", Code: probeCode(err)}
	}
	key, err := s.scanKey(scope, profile)
	if err != nil {
		return ScanOutcome{Status: "failed", Code: "sandbox_unavailable"}
	}
	_, inventoryErr := s.collectInventory(ctx, id, root, scope)
	out := s.scanTree(ctx, id, root, scope, key, profile == "quick", nil)
	if inventoryErr != nil && out.Status == "completed" {
		out.Status, out.Code = "partial", "scan_incomplete"
	}
	return out
}

func (s *Scanner) probe(ctx context.Context, root *os.File, scope scanScope) error {
	select {
	case s.worker <- struct{}{}:
		defer func() { <-s.worker }()
	case <-ctx.Done():
		return ctx.Err()
	}
	return workerbox.Probe(ctx, root, scopedOptions(s.options, scope.limits))
}

var errScanStopped = errors.New("pemindaian tidak dapat dilanjutkan")

func (s *Scanner) scanTree(ctx context.Context, id string, root *os.File, scope scanScope, key string, cached bool, monitor *targetwatch.Monitor) ScanOutcome {
	outcome := ScanOutcome{Status: "completed"}
	var missing bool
	var stopCode string
	var install func(string, *os.File)
	if monitor != nil {
		install = monitor.Add
	}
	incomplete, walkErr := targetwatch.Walk(ctx, root, scope.limits.ExcludePaths, install, func(relative string) error {
		if monitor != nil {
			monitor.Poll(time.Now(), scope.stability(), scope.limits.ExcludePaths)
			if monitor.Overflow {
				return errScanStopped
			}
			if monitor.Blocked(relative, time.Now()) {
				missing = true
				return nil
			}
			monitor.Done(relative)
		}
		result, retry, err := s.scanOne(ctx, id, root, scope, key, relative, cached)
		if err != nil {
			stopCode = "temporary_unavailable"
			return err
		}
		if result.SHA256 != "" {
			outcome.Files++
		}
		if result.Status != "inspected" || result.Analysis == nil || result.Analysis.Status != "analyzed" {
			missing = true
		}
		if retry && monitor != nil {
			monitor.Defer(relative, time.Now().Add(scope.stability()))
		}
		switch result.Reason {
		case "disk_limit", "sandbox_unavailable":
			stopCode = result.Reason
			return errScanStopped
		}
		return nil
	})
	if stopCode != "" {
		outcome.Code = stopCode
		outcome.Status = "partial"
		if outcome.Files == 0 {
			outcome.Status = "failed"
		}
		return outcome
	}
	if incomplete || missing || walkErr != nil {
		outcome.Status, outcome.Code = "partial", "scan_incomplete"
	}
	return outcome
}

func (s *Scanner) scanOne(ctx context.Context, id string, root *os.File, scope scanScope, key, relative string, cached bool) (filepipe.Result, bool, error) {
	select {
	case s.worker <- struct{}{}:
		defer func() { <-s.worker }()
	case <-ctx.Done():
		return filepipe.Result{}, false, ctx.Err()
	}
	fd := int(root.Fd())
	stamp, err := targetpath.RegularStamp(fd, relative)
	if errors.Is(err, os.ErrNotExist) {
		return filepipe.Result{Status: "missing", Reason: "file_deleted"}, false, s.spool.markMissing(ctx, id, relative)
	}
	if errors.Is(err, targetpath.ErrUnsafeFile) {
		return filepipe.Result{Status: "unsupported", Reason: "file_unavailable"}, false, s.spool.forgetObservation(ctx, id, relative)
	}
	if err != nil {
		return filepipe.Result{Status: "failed", Reason: "access_denied"}, false, err
	}
	if time.Now().Before(stamp.LastChange().Add(scope.stability())) {
		return filepipe.Result{Status: "partial", Reason: "file_unstable"}, true, nil
	}
	before, err := json.Marshal(stamp)
	if err != nil {
		return filepipe.Result{}, false, err
	}
	if cached {
		result, found, err := s.spool.lastObservation(ctx, id, relative, before, key)
		if err != nil {
			return result, false, err
		}
		if found && (!scope.limits.AutoQuarantine || quarantineRule(result) == "") && !signatureStale(scope.signatures, result) {
			fresh, err := targetpath.RegularStamp(fd, relative)
			if err == nil && fresh == stamp {
				return result, false, nil
			}
			return filepipe.Result{Status: "partial", Reason: "file_changed"}, true, nil
		}
	}
	options := s.options
	options.Rules = scope.rules
	result := inspectApprovedFile(ctx, root, options, scope.limits, relative)
	applySignatures(scope.signatures, &result)
	if err := ctx.Err(); err != nil {
		return filepipe.Result{}, false, err
	}
	after, err := targetpath.RegularStamp(fd, relative)
	if errors.Is(err, os.ErrNotExist) {
		return filepipe.Result{Status: "missing", Reason: "file_deleted"}, false, s.spool.markMissing(ctx, id, relative)
	}
	if errors.Is(err, targetpath.ErrUnsafeFile) {
		return filepipe.Result{Status: "unsupported", Reason: "file_unavailable"}, false, s.spool.forgetObservation(ctx, id, relative)
	}
	if err != nil {
		return filepipe.Result{Status: "failed", Reason: "access_denied"}, false, err
	}
	if after != stamp || result.Reason == "file_changed" {
		changed := filepipe.Result{Status: "partial", Reason: "file_changed"}
		return changed, true, s.spool.observe(ctx, id, relative, before, key, changed)
	}
	if result.Reason == "disk_limit" || result.Reason == "sandbox_unavailable" {
		return result, false, nil
	}
	eligible := scope.limits.AutoQuarantine && scope.limits.QuarantineGiB > 0 && quarantineRule(result) != ""
	if eligible {
		allowed, err := whitelistAllowed(ctx, scope.state, id, result.SHA256)
		if err != nil {
			result.Status, result.Reason = "partial", "quarantine_policy_unavailable"
			eligible = false
		} else if allowed {
			result.Whitelisted = true
			eligible = false
		}
	}
	if err := s.spool.observe(ctx, id, relative, before, key, result); err != nil {
		return result, false, err
	}
	if eligible {
		if err := s.quarantine(ctx, id, relative, stamp, result, scope.limits.QuarantineGiB); err != nil {
			result.Status, result.Reason = "partial", "quarantine_incomplete"
		}
	}
	return result, result.Reason == "quarantine_policy_unavailable", nil
}

func (s *Scanner) prune(ctx context.Context, id string, root *os.File, scope scanScope) error {
	rows, err := s.spool.db.QueryContext(ctx, "SELECT path FROM file_observations WHERE target_id=? AND policy<>'missing'", id)
	if err != nil {
		return err
	}
	var paths []string
	for rows.Next() {
		var path string
		if err := rows.Scan(&path); err != nil {
			rows.Close()
			return err
		}
		paths = append(paths, path)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	for _, path := range paths {
		_, err := targetpath.RegularStamp(int(root.Fd()), path)
		if targetwatch.Excluded(scope.limits.ExcludePaths, path) || errors.Is(err, targetpath.ErrUnsafeFile) {
			if err := s.spool.forgetObservation(ctx, id, path); err != nil {
				return err
			}
		} else if errors.Is(err, os.ErrNotExist) {
			if err := s.spool.markMissing(ctx, id, path); err != nil {
				return err
			}
		}
	}
	return nil
}
