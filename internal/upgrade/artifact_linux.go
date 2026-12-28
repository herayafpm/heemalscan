package upgrade

import (
	"archive/tar"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/herayafpm/heemalscan/internal/licensing"
	"github.com/herayafpm/heemalscan/internal/schemaplan"
	"github.com/herayafpm/heemalscan/internal/updatepkg"
	"golang.org/x/sys/unix"
)

type Release struct {
	Version  string          `json:"version"`
	Debian   string          `json:"debian_version"`
	SHA256   string          `json:"sha256"`
	Protocol string          `json:"protocol"`
	Spool    int             `json:"spool,omitempty"`
	Schema   schemaplan.Plan `json:"migrations,omitempty"`
}

func keyFiles(dir string) (map[string]ed25519.PublicKey, error) {
	files, err := filepath.Glob(filepath.Join(dir, "*.pem"))
	if err != nil {
		return nil, err
	}
	var trust licensing.TrustFiles
	for _, f := range files {
		info, err := os.Lstat(f)
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 {
			return nil, errors.New("trust pembaruan harus berupa file lokal yang dilindungi")
		}
		if err := trust.Add(strings.TrimSuffix(filepath.Base(f), ".pem") + "=" + f); err != nil {
			return nil, err
		}
	}
	return trust.Load()
}

func stageRelease(ctx context.Context, input, destination, role, engine string, keys map[string]ed25519.PublicKey) (Release, updatepkg.Manifest, error) {
	var release Release
	var manifest updatepkg.Manifest
	fd, err := unix.Open(input, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NONBLOCK|unix.O_NOFOLLOW, 0)
	if err != nil {
		return release, manifest, err
	}
	in := os.NewFile(uintptr(fd), input)
	defer in.Close()
	if info, err := in.Stat(); err != nil || !info.Mode().IsRegular() || info.Size() > int64(updatepkg.MaxEnvelope) {
		return release, manifest, updatepkg.ErrInvalid
	}
	pkg, err := updatepkg.Read(ctx, in, keys, engine, time.Now())
	if err != nil {
		return release, manifest, err
	}
	defer pkg.Close()
	manifest = pkg.Manifest
	arch := runtime.GOARCH
	if arch != "amd64" && arch != "arm64" {
		return release, manifest, errors.New("arsitektur host tidak didukung")
	}
	if manifest.Kind != "software" || manifest.Channel != role+"-linux-"+arch {
		return release, manifest, errors.New("kanal paket software tidak sesuai peran host")
	}
	file, err := os.OpenFile(destination, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return release, manifest, err
	}
	_, err = io.Copy(file, pkg.Payload())
	if err = errors.Join(err, file.Sync(), file.Close()); err != nil {
		return release, manifest, err
	}
	release = Release{Version: manifest.Version, Debian: strings.Replace(manifest.Version, "-", "~", 1), SHA256: manifest.SHA256}
	actual, err := exec.CommandContext(ctx, "/usr/bin/dpkg-deb", "--show", "--showformat=${Package} ${Version} ${Architecture}", destination).Output()
	if err != nil || string(actual) != "heemalscan-"+role+" "+release.Debian+" "+arch {
		return release, manifest, errors.New("nama, versi Debian, atau arsitektur .deb tidak cocok dengan manifest")
	}
	share := "usr/share/heemalscan-" + role + "/"
	want := map[string]int64{share + "protocol-version": 64}
	if role == "server" {
		want[share+"migration-plan.json"] = schemaplan.MaxBytes
	} else {
		want[share+"spool-version"] = 64
	}
	files, err := debFiles(ctx, destination, want)
	if err != nil {
		return release, manifest, err
	}
	release.Protocol = strings.TrimSpace(string(files[share+"protocol-version"]))
	if release.Protocol != agentlink.ProtocolVersion {
		return release, manifest, errors.New("rilis memerlukan protokol di luar jendela rolling upgrade")
	}
	if role == "server" {
		release.Schema, err = schemaplan.Decode(strings.NewReader(string(files[share+"migration-plan.json"])))
	} else {
		release.Spool, err = strconv.Atoi(strings.TrimSpace(string(files[share+"spool-version"])))
		if err == nil && release.Spool < 1 {
			err = errors.New("versi antrean SQLite tidak valid")
		}
	}
	return release, manifest, err
}

// Read only explicitly named release metadata from the data archive.
func debFiles(ctx context.Context, pkg string, want map[string]int64) (map[string][]byte, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/dpkg-deb", "--fsys-tarfile", pkg)
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	r := tar.NewReader(out)
	found := make(map[string][]byte, len(want))
	var readErr error
	for {
		h, err := r.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			readErr = err
			break
		}
		name := strings.TrimPrefix(h.Name, "./")
		if limit, ok := want[name]; ok {
			if found[name] != nil || h.Typeflag != tar.TypeReg || h.Size <= 0 || h.Size > limit {
				readErr = errors.New("metadata upgrade dalam .deb tidak valid")
				break
			}
			found[name], readErr = io.ReadAll(r)
			if readErr != nil {
				break
			}
		}
	}
	if readErr != nil {
		cancel()
		_ = cmd.Wait()
		return nil, readErr
	}
	if _, err := io.Copy(io.Discard, out); err != nil {
		cancel()
		_ = cmd.Wait()
		return nil, err
	}
	if err := cmd.Wait(); err != nil {
		return nil, err
	}
	if len(found) != len(want) {
		return nil, errors.New(".deb tidak memuat metadata upgrade yang lengkap")
	}
	return found, nil
}

func verifyDeb(path, expected string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	hash := sha256.New()
	n, err := io.Copy(hash, io.LimitReader(f, int64(updatepkg.MaxEnvelope)+1))
	if err != nil || n > int64(updatepkg.MaxEnvelope) || hex.EncodeToString(hash.Sum(nil)) != expected {
		return fmt.Errorf("checksum .deb di jurnal berbeda: %s", filepath.Base(path))
	}
	return nil
}

func samePlan(a, b schemaplan.Plan) bool { return slices.Equal(a, b) }
