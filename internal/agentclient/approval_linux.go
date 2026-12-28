//go:build linux && (amd64 || arm64)

package agentclient

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/herayafpm/heemalscan/internal/filepipe"
	"github.com/herayafpm/heemalscan/internal/targetpath"
	"github.com/herayafpm/heemalscan/internal/workerbox"
)

type approval struct {
	Path     string
	Version  int
	Identity targetpath.Identity
}

func loadTarget(ctx context.Context, state State, id string) (agentlink.ScopedTarget, error) {
	var scope agentlink.ScopedTarget
	if !agentlink.IDPattern.MatchString(id) {
		return scope, errors.New("ID target tidak valid")
	}
	client, err := stateClient(state)
	if err != nil {
		return scope, err
	}
	defer client.CloseIdleConnections()
	_, err = exchange(ctx, state.Server, http.MethodGet, "/agent/v1/targets/"+id, client, nil, &scope)
	if err == nil && (scope.ID != id || scope.Version <= 0 || !targetpath.Absolute(scope.RootPath)) {
		err = errors.New("scope target tidak valid")
	}
	return scope, err
}

func sendValidation(ctx context.Context, state State, id string, input agentlink.TargetValidation) error {
	client, err := stateClient(state)
	if err != nil {
		return err
	}
	defer client.CloseIdleConnections()
	status, err := exchange(ctx, state.Server, http.MethodPost, "/agent/v1/targets/"+id+"/validation", client, input, nil)
	if err == nil && status != http.StatusNoContent {
		return errors.New("konfirmasi validasi target tidak valid")
	}
	return err
}

func scopedOptions(o workerbox.Options, limits agentlink.WorkerLimits) workerbox.Options {
	o.CPUPercent = min(o.CPUPercent, limits.CPUPercent)
	o.MemoryMiB = min(o.MemoryMiB, limits.MemoryMiB)
	o.Timeout = min(o.Timeout, time.Duration(limits.TimeoutSeconds)*time.Second)
	o.DiskGiB = max(o.DiskGiB, limits.DiskGiB)
	o.DiskPercent = max(o.DiskPercent, limits.DiskPercent)
	return o
}

func openScopedRoot(path, stateDirectory string) (*os.File, targetpath.Identity, error) {
	statePath, err := filepath.Abs(stateDirectory)
	if err == nil {
		statePath, err = filepath.EvalSymlinks(statePath)
	}
	if err != nil || statePath == "/" || targetpath.Within(path, statePath) || targetpath.Within(statePath, path) {
		return nil, targetpath.Identity{}, errors.New("direktori target bertumpang tindih dengan penyimpanan privat agent")
	}
	return targetpath.OpenRoot(path)
}

func ApproveTarget(ctx context.Context, spool *Spool, state State, id, path string, options workerbox.Options) error {
	scope, err := loadTarget(ctx, state, id)
	if err != nil {
		return err
	}
	if scope.Status != "pending" && scope.Status != "active" {
		return errors.New("status target tidak mengizinkan persetujuan")
	}
	if path != scope.RootPath {
		return errors.New("--root harus persis sama dengan direktori target yang didaftarkan")
	}
	report := agentlink.TargetValidation{Version: scope.Version}
	root, identity, err := openScopedRoot(path, options.DiskPath)
	if err != nil {
		report.Reason = "path_unavailable"
	} else {
		defer root.Close()
		err = workerbox.Probe(ctx, root, scopedOptions(options, scope.Limits))
		report.Reason = probeCode(err)
	}
	if err != nil {
		if scope.Status == "pending" && ctx.Err() == nil {
			return errors.Join(err, sendValidation(ctx, state, id, report))
		}
		return err
	}
	payload, err := json.Marshal(approval{Path: path, Version: scope.Version, Identity: identity})
	if err != nil {
		return err
	}
	_, err = spool.db.ExecContext(ctx, `INSERT INTO approved_targets(target_id,payload) VALUES(?,?)
		ON CONFLICT(target_id) DO UPDATE SET payload=excluded.payload`, id, payload)
	if err != nil {
		return err
	}
	report.Accepted = true
	return sendValidation(ctx, state, id, report)
}

func InspectTargetFile(ctx context.Context, spool *Spool, state State, id, path string, options workerbox.Options) filepipe.Result {
	if !targetpath.Relative(path) {
		return filepipe.Result{Status: "failed", Reason: "invalid_path"}
	}
	root, limits, reason := openApproved(ctx, spool, state, id, options.DiskPath)
	if reason != "" {
		return filepipe.Result{Status: "failed", Reason: reason}
	}
	defer root.Close()
	for _, exclude := range limits.ExcludePaths {
		if targetpath.Within(exclude, path) {
			return filepipe.Result{Status: "unsupported", Reason: "excluded_path"}
		}
	}
	rules, err := spool.rulePayload(ctx, state)
	if err != nil {
		return filepipe.Result{Status: "failed", Reason: "rules_unavailable"}
	}
	options.Rules = rules
	catalog, err := spool.signatureSet(ctx, state)
	if err != nil {
		return filepipe.Result{Status: "failed", Reason: "rules_unavailable"}
	}
	result := inspectApprovedFile(ctx, root, options, limits, path)
	applySignatures(catalog, &result)
	return result
}

func inspectApprovedFile(ctx context.Context, root *os.File, options workerbox.Options, limits agentlink.WorkerLimits, path string) filepipe.Result {
	var reason string
	fileLimits := filepipe.Limits{FileMiB: limits.FileMiB, ExpandedMiB: limits.ExpandedMiB, Entries: limits.Entries, Depth: limits.Depth}
	if !fileLimits.Valid() {
		return filepipe.Result{Status: "failed", Reason: "invalid_limits"}
	}
	result, err := workerbox.InspectFile(ctx, root, scopedOptions(options, limits), path, fileLimits)
	switch {
	case err == nil:
		return result
	case errors.Is(err, workerbox.ErrTimeout):
		reason = "worker_timeout"
	case errors.Is(err, workerbox.ErrOOM):
		reason = "worker_memory_limit"
	default:
		reason = probeCode(err)
	}
	return filepipe.Result{Status: "failed", Reason: reason}
}

func openApproved(ctx context.Context, spool *Spool, state State, id, stateDir string) (*os.File, agentlink.WorkerLimits, string) {
	local, limits, reason := approvedScope(ctx, spool, state, id)
	if reason != "" {
		return nil, limits, reason
	}
	root, err := pinApproval(local, stateDir)
	if err != nil {
		return nil, limits, "target_scope_invalid"
	}
	return root, limits, ""
}

func approvedScope(ctx context.Context, spool *Spool, state State, id string) (approval, agentlink.WorkerLimits, string) {
	var noLimits agentlink.WorkerLimits
	var payload []byte
	var local approval
	if spool.db.QueryRowContext(ctx, "SELECT payload FROM approved_targets WHERE target_id=?", id).Scan(&payload) != nil ||
		json.Unmarshal(payload, &local) != nil {
		return approval{}, noLimits, "target_not_approved"
	}
	scope, err := loadTarget(ctx, state, id)
	if err != nil {
		var response HTTPError
		if errors.As(err, &response) && response.Status < 500 {
			return approval{}, noLimits, "target_scope_invalid"
		}
		return approval{}, noLimits, "temporary_unavailable"
	}
	if scope.Status != "active" || local.Path != scope.RootPath || local.Version != scope.Version {
		return approval{}, noLimits, "target_scope_invalid"
	}
	return local, scope.Limits, ""
}

func pinApproval(local approval, stateDir string) (*os.File, error) {
	root, identity, err := openScopedRoot(local.Path, stateDir)
	if err != nil {
		return nil, err
	}
	if identity != local.Identity {
		root.Close()
		return nil, errors.New("identitas direktori target berubah")
	}
	return root, nil
}

func probeCode(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, workerbox.ErrDenied):
		return "access_denied"
	case errors.Is(err, workerbox.ErrDisk):
		return "disk_limit"
	case errors.Is(err, workerbox.ErrOOM), errors.Is(err, workerbox.ErrTimeout):
		return "worker_limit"
	default:
		return "sandbox_unavailable"
	}
}
