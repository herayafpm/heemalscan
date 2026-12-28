//go:build linux && (amd64 || arm64)

package workerbox

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"

	"github.com/herayafpm/heemalscan/internal/detect"
	"github.com/herayafpm/heemalscan/internal/filepipe"
	"github.com/herayafpm/heemalscan/internal/targetpath"
	"golang.org/x/sys/unix"
)

type fileRequest struct {
	Path   string          `json:"relative_path"`
	Limits filepipe.Limits `json:"limits"`
	Rules  []byte          `json:"rules,omitempty"`
}

const maxFileRequest = 32*1024 + ((detect.MaxRuleSetBytes+2)/3)*4 + 1024

func InspectFile(ctx context.Context, root *os.File, o Options, path string, limits filepipe.Limits) (filepipe.Result, error) {
	return requestInspection(ctx, root, o, "--inspect-file", path, limits)
}

func InspectUpload(ctx context.Context, file *os.File, o Options, name string, limits filepipe.Limits) (filepipe.Result, error) {
	return requestInspection(ctx, file, o, "--inspect-upload", name, limits)
}

func requestInspection(ctx context.Context, root *os.File, o Options, mode, path string, limits filepipe.Limits) (filepipe.Result, error) {
	if !targetpath.Relative(path) || !limits.Valid() || len(o.Rules) > detect.MaxRuleSetBytes {
		return filepipe.Result{}, ErrDenied
	}
	input, err := json.Marshal(fileRequest{Path: path, Limits: limits, Rules: o.Rules})
	if err != nil {
		return filepipe.Result{}, err
	}
	// Path escapes may expand during JSON encoding. The input size remains bounded.
	if len(input) > maxFileRequest {
		return filepipe.Result{}, ErrDenied
	}
	response, err := runWorker(ctx, root, o, mode, bytes.NewReader(input))
	if err != nil {
		return filepipe.Result{}, err
	}
	var result filepipe.Result
	if err := json.Unmarshal(response, &result); err != nil || result.Status == "" {
		return filepipe.Result{}, ErrUnavailable
	}
	return result, nil
}

func InspectWorker() error {
	if err := enterTarget(); err != nil {
		return err
	}
	request, err := readFileRequest()
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(inspectRelative(3, request))
}

// UploadWorker has access to a read-only descriptor and receives no directory capability.
func UploadWorker() error {
	if unix.Geteuid() == 0 || unix.Getegid() == 0 {
		return ErrDenied
	}
	_ = unix.Close(4)
	if err := Enter(-1); err != nil {
		return err
	}
	var before, after unix.Stat_t
	flags, err := unix.FcntlInt(3, unix.F_GETFL, 0)
	if err != nil || flags&(unix.O_ACCMODE|unix.O_PATH) != unix.O_RDONLY || unix.Fstat(3, &before) != nil ||
		before.Mode&unix.S_IFMT != unix.S_IFREG || before.Nlink != 1 {
		return ErrDenied
	}
	request, err := readFileRequest()
	if err != nil {
		return err
	}
	engine, err := inspectionRules(request.Rules)
	if err != nil {
		return ErrUnavailable
	}
	input := os.NewFile(3, "upload")
	defer input.Close()
	result := filepipe.InspectWithRules(input, before.Size, request.Limits, request.Path, engine)
	if unix.Fstat(3, &after) != nil || before.Ino != after.Ino || before.Size != after.Size || before.Nlink != after.Nlink ||
		before.Ctim != after.Ctim || before.Mtim != after.Mtim {
		result = filepipe.Result{Status: "failed", Reason: "file_changed"}
	}
	return json.NewEncoder(os.Stdout).Encode(result)
}

func readFileRequest() (fileRequest, error) {
	const maxInput = maxFileRequest
	input, err := io.ReadAll(io.LimitReader(os.Stdin, maxInput+1))
	if err != nil || len(input) > maxInput {
		return fileRequest{}, ErrDenied
	}
	d := json.NewDecoder(bytes.NewReader(input))
	d.DisallowUnknownFields()
	var request fileRequest
	if d.Decode(&request) != nil || d.Decode(new(any)) != io.EOF ||
		!targetpath.Relative(request.Path) || !request.Limits.Valid() || len(request.Rules) > detect.MaxRuleSetBytes {
		return fileRequest{}, ErrDenied
	}
	return request, nil
}

func inspectRelative(root int, request fileRequest) filepipe.Result {
	file, err := targetpath.OpenRegular(root, request.Path)
	switch {
	case errors.Is(err, targetpath.ErrUnsafeFile):
		return filepipe.Result{Status: "unsupported", Reason: "unsafe_file"}
	case errors.Is(err, os.ErrPermission):
		return filepipe.Result{Status: "failed", Reason: "access_denied"}
	case err != nil:
		return filepipe.Result{Status: "failed", Reason: "file_unavailable"}
	}
	defer file.Close()
	engine, err := inspectionRules(request.Rules)
	if err != nil {
		return filepipe.Result{Status: "failed", Reason: "rules_unavailable"}
	}
	result := filepipe.InspectWithRules(file, file.Size(), request.Limits, request.Path, engine)
	if !file.Unchanged(root, request.Path) {
		return filepipe.Result{Status: "failed", Reason: "file_changed"}
	}
	return result
}

func inspectionRules(raw []byte) (*detect.Engine, error) {
	if len(raw) == 0 {
		return detect.Default()
	}
	return detect.Compile(raw)
}
