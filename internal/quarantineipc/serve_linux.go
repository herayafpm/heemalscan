package quarantineipc

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"time"

	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/herayafpm/heemalscan/internal/targetpath"
	"golang.org/x/sys/unix"
)

type entry struct {
	ID       string `json:"target_id"`
	Root     string `json:"root_path"`
	HoldPath string `json:"hold_path,omitempty"`
	targetpath.Identity
}

func Serve(ctx context.Context, o Options) error {
	if !targetpath.Absolute(o.Socket) || !targetpath.Absolute(o.Manifest) || o.PeerUID == 0 ||
		o.PeerUID == uint32(unix.Geteuid()) {
		return ErrUnavailable
	}
	socketDir, err := safeDirectory(filepath.Dir(o.Socket), false)
	if err != nil {
		return err
	}
	defer socketDir.Close()
	manifestDir, err := safeDirectory(filepath.Dir(o.Manifest), true)
	if err != nil {
		return err
	}
	defer manifestDir.Close()
	entries, err := loadManifest(int(manifestDir.Fd()), filepath.Base(o.Manifest))
	if err != nil {
		return err
	}
	var store *vault
	if o.Vault != "" {
		store, err = newVault(o, entries)
		if err != nil {
			return err
		}
		defer store.close()
		breakNotices := make(chan os.Signal, 1)
		signal.Notify(breakNotices, unix.SIGIO)
		defer signal.Stop(breakNotices)
		store.recover(ctx)
	}
	socketPath := filepath.Join("/proc/self/fd", strconv.FormatUint(uint64(socketDir.Fd()), 10), filepath.Base(o.Socket))
	listener, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: socketPath, Net: "unixpacket"})
	if err != nil {
		return err
	}
	defer listener.Close()
	if err := os.Chown(socketPath, -1, int(o.GroupID)); err != nil {
		return err
	}
	if err := os.Chmod(socketPath, 0660); err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { _ = listener.Close() })
	defer stop()
	for {
		conn, err := listener.AcceptUnix()
		if ctx.Err() != nil {
			if conn != nil {
				_ = conn.Close()
			}
			return nil
		}
		if err != nil {
			return err
		}
		handle(ctx, conn, o.PeerUID, entries, store)
	}
}

func safeDirectory(path string, manifest bool) (*os.File, error) {
	root, _, err := targetpath.OpenRoot(path)
	if err != nil {
		return nil, err
	}
	var st unix.Stat_t
	if err := unix.Fstat(int(root.Fd()), &st); err != nil {
		root.Close()
		return nil, err
	}
	if st.Mode&0027 != 0 || (st.Uid != uint32(unix.Geteuid()) && !(manifest && st.Uid == 0)) {
		root.Close()
		return nil, errors.New("direktori helper harus privat dan dimiliki operator tepercaya")
	}
	return root, nil
}

func loadManifest(directory int, name string) (map[string]entry, error) {
	fd, err := unix.Openat(directory, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), "helper-manifest")
	defer file.Close()
	const maxManifest = 256 * 1024
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG ||
		st.Mode&0022 != 0 || (st.Uid != 0 && st.Uid != uint32(unix.Geteuid())) || st.Size > maxManifest {
		return nil, errors.New("manifest helper tidak valid")
	}
	raw, err := io.ReadAll(io.LimitReader(file, maxManifest+1))
	var manifest struct {
		Targets []entry `json:"targets"`
	}
	if err != nil || len(raw) > maxManifest || !decode(raw, &manifest) || len(manifest.Targets) == 0 || len(manifest.Targets) > 1024 {
		return nil, errors.New("format manifest helper tidak valid")
	}
	result := make(map[string]entry, len(manifest.Targets))
	for _, target := range manifest.Targets {
		if !agentlink.IDPattern.MatchString(target.ID) || !targetpath.Absolute(target.Root) || target.Inode == 0 {
			return nil, errors.New("scope manifest helper tidak valid")
		}
		if _, exists := result[target.ID]; exists {
			return nil, errors.New("ID target berulang dalam manifest helper")
		}
		result[target.ID] = target
	}
	return result, nil
}

func decode(raw []byte, value any) bool {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	return d.Decode(value) == nil && d.Decode(new(any)) == io.EOF
}

func handle(ctx context.Context, conn *net.UnixConn, uid uint32, entries map[string]entry, store *vault) {
	defer conn.Close()
	raw, err := conn.SyscallConn()
	if err != nil {
		return
	}
	var cred *unix.Ucred
	var peerError error
	if raw.Control(func(fd uintptr) {
		cred, peerError = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}) != nil || peerError != nil || cred == nil || cred.Uid != uid {
		return
	}
	if conn.SetDeadline(time.Now().Add(2*time.Second)) != nil {
		return
	}
	var data [maxPacket]byte
	n, _, flags, _, err := conn.ReadMsgUnix(data[:], nil)
	var request Request
	result := []byte(`{"ok":false}`)
	if err != nil || flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) != 0 || !decode(data[:n], &request) {
		_, _ = conn.Write(result)
		return
	}
	switch {
	case request.Operation == "check" && targetpath.Relative(request.Relative):
		if target, exists := entries[request.TargetID]; exists {
			root, identity, err := targetpath.OpenRoot(target.Root)
			if err == nil {
				if target.Identity == identity && targetpath.CheckRegular(int(root.Fd()), request.Relative) == nil {
					result = []byte(`{"ok":true}`)
				}
				root.Close()
			}
		}
	case store != nil && agentlink.IDPattern.MatchString(request.ID):
		work, cancel := context.WithTimeout(ctx, 60*time.Second)
		defer cancel()
		_ = conn.SetWriteDeadline(time.Now().Add(63 * time.Second))
		var reply Outcome
		switch request.Operation {
		case "quarantine":
			reply = store.run(work, request)
		case "status":
			reply = Outcome{ID: request.ID, Status: "not_found"}
			if rec, exists := store.records[request.ID]; exists {
				reply = rec.Result
				if rec.Phase != "terminal" {
					reply = store.resume(work, &rec)
				}
				size := rec.Request.Stamp.Size
				reply.Size = &size
			}
		case "restore", "restore_with_whitelist", "delete":
			reply = store.applyLifecycle(work, request)
		default:
			_, _ = conn.Write(result)
			return
		}
		result, _ = json.Marshal(reply)
	}
	_, _ = conn.Write(result)
}
