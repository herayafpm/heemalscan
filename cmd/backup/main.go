package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"filippo.io/age"
	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/herayafpm/heemalscan/internal/backup"
	"github.com/herayafpm/heemalscan/internal/buildinfo"
)

func main() {
	args := os.Args[1:]
	var err error
	switch {
	case len(args) == 1 && args[0] == "--version":
		err = printResult(buildinfo.Current())
	case len(args) == 2 && args[0] == "keygen":
		err = keygen(args[1])
	case len(args) >= 1 && args[0] == "settings":
		err = printSettings(args[1:])
	case len(args) >= 1 && args[0] == "record-verification":
		err = recordVerification(args[1:])
	case len(args) >= 2 && args[0] == "coverage":
		err = coverage(args[1:], time.Now())
	case len(args) >= 1:
		err = run(args[0], args[1:])
	default:
		err = errors.New("gunakan heemalscan-backup keygen FILE | verify | unpack | coverage RECEIPT_PUSAT [RECEIPT_AGENT...] | settings | record-verification")
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func keygen(path string) error {
	identity, err := age.GenerateX25519Identity()
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(f, identity.String())
	if err := errors.Join(err, f.Sync(), f.Close()); err != nil {
		_ = os.Remove(path)
		return err
	}
	_, err = fmt.Fprintln(os.Stdout, identity.Recipient())
	return err
}

func printResult(value any) error { return json.NewEncoder(os.Stdout).Encode(value) }

func readReceipt(path string) (backup.Receipt, error) {
	var value backup.Receipt
	f, err := os.Open(path)
	if err != nil {
		return value, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 2<<20))
	if err != nil || len(data) == 2<<20 || json.Unmarshal(data, &value) != nil {
		return value, errors.New("bukti backup tidak valid")
	}
	return value, nil
}

func coverage(paths []string, now time.Time) error {
	center, err := readReceipt(paths[0])
	if err != nil || center.Role != "server" || center.Status != "complete" || !recent(center.CreatedAt, now) {
		return errors.New("diperlukan bukti backup pusat yang lengkap dan masih baru")
	}
	agents := map[string]backup.Receipt{}
	for _, path := range paths[1:] {
		item, err := readReceipt(path)
		if err != nil || item.Role != "agent" {
			return fmt.Errorf("bukti backup agent tidak valid: %s", path)
		}
		if item.Source == "" && item.Status != "complete" {
			continue
		}
		if !agentlink.IDPattern.MatchString(item.Source) {
			return fmt.Errorf("identitas pada bukti backup agent tidak valid: %s", path)
		}
		if !item.CreatedAt.Before(agents[item.Source].CreatedAt) {
			agents[item.Source] = item
		}
	}
	missing := []string{}
	for _, id := range center.ExpectedAgents {
		item := agents[id]
		if item.Status != "complete" || !recent(item.CreatedAt, now) || len(item.SHA256) != 64 {
			missing = append(missing, id)
		}
	}
	status := "complete"
	if len(missing) > 0 {
		status = "partial"
	}
	err = printResult(struct {
		Status  string   `json:"status"`
		Missing []string `json:"missing_agents"`
	}{status, missing})
	if status == "partial" {
		err = errors.Join(err, errors.New("cakupan backup agent belum lengkap"))
	}
	return err
}

func recent(created, now time.Time) bool {
	return !created.Before(now.Add(-36*time.Hour)) && !created.After(now.Add(5*time.Minute))
}

type values []string

func (v *values) String() string { return strings.Join(*v, " ") }
func (v *values) Set(s string) error {
	if s == "" || len(*v) == 16 {
		return errors.New("berikan 1–16 kunci backup")
	}
	*v = append(*v, s)
	return nil
}
