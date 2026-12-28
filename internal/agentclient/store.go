package agentclient

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"os"
	"time"

	"github.com/herayafpm/heemalscan/internal/agentlink"
)

const stateFile = "identity.json"

type Store struct {
	root *os.Root
	lock *os.File
}

type State struct {
	Server                string                       `json:"server"`
	ServerCA              string                       `json:"server_ca,omitempty"`
	AgentID               string                       `json:"agent_id"`
	AgentCA               string                       `json:"agent_ca"`
	Cert                  string                       `json:"certificate"`
	Key                   string                       `json:"key"`
	Pending               string                       `json:"pending_key,omitempty"`
	Sequence              int64                        `json:"heartbeat_sequence"`
	LicenseKeys           map[string]ed25519.PublicKey `json:"license_keys,omitempty"`
	UpdateKeys            map[string]ed25519.PublicKey `json:"update_keys,omitempty"`
	Entitlement           *agentlink.Entitlement       `json:"entitlement,omitempty"`
	LicenseSeenAt         time.Time                    `json:"license_seen_at,omitzero"`
	SpoolQuotaMiB         int                          `json:"spool_quota_mib,omitempty"`
	FullScanConcurrency   int                          `json:"full_scan_concurrency,omitempty"`
	FileWorkerConcurrency int                          `json:"file_worker_concurrency,omitempty"`
}

func OpenStore(path string, create bool) (*Store, error) {
	if create {
		if err := os.MkdirAll(path, 0700); err != nil {
			return nil, err
		}
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("direktori identitas harus privat dengan mode 0700")
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, err
	}
	lock, err := root.OpenFile(".lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		root.Close()
		return nil, err
	}
	if err := lockState(lock); err != nil {
		lock.Close()
		root.Close()
		return nil, err
	}
	return &Store{root: root, lock: lock}, nil
}

func (s *Store) Close() {
	s.lock.Close()
	s.root.Close()
}

func (s *Store) Read() (State, error) {
	return readState(s.root)
}

// ReadIdentity reads one atomic identity revision without taking the daemon's writer lock.
func ReadIdentity(directory string) (State, error) {
	info, err := os.Lstat(directory)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return State{}, errors.New("direktori identitas agent tidak valid")
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		return State{}, err
	}
	defer root.Close()
	return readState(root)
}

func readState(root *os.Root) (State, error) {
	info, err := root.Lstat(stateFile)
	if err != nil {
		return State{}, err
	}
	if !info.Mode().IsRegular() {
		return State{}, errors.New("file identitas agent tidak valid")
	}
	file, err := root.Open(stateFile)
	if err != nil {
		return State{}, err
	}
	defer file.Close()
	info, err = file.Stat()
	if err != nil {
		return State{}, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > 256*1024 {
		return State{}, errors.New("file identitas harus privat dan valid")
	}
	raw, err := io.ReadAll(io.LimitReader(file, 256*1024+1))
	if err != nil {
		return State{}, err
	}
	var state State
	if err := json.Unmarshal(raw, &state); err != nil || state.Sequence < 0 {
		return State{}, errors.New("isi identitas agent tidak valid")
	}
	return state, nil
}

func (s *Store) Write(state State) error {
	buffer, err := json.Marshal(state)
	if err != nil {
		return err
	}
	path := ".identity-" + rand.Text()
	file, err := s.root.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer s.root.Remove(path)
	if _, err = file.Write(buffer); err == nil {
		err = file.Sync()
	}
	closeErr := file.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if err := s.root.Rename(path, stateFile); err != nil {
		return err
	}
	dir, err := s.root.Open(".")
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}
