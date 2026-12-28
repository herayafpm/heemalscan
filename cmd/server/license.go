package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/herayafpm/heemalscan/internal/agents"
	"github.com/herayafpm/heemalscan/internal/licensing"
	"github.com/jackc/pgx/v5/pgxpool"
)

type offlineLicense struct {
	binding     bool
	file        string
	trust       licensing.TrustFiles
	revocations []string
}

func (o *offlineLicense) register(flags *flag.FlagSet) {
	flags.BoolVar(&o.binding, "license-binding", false, "Cetak hash kunci publik instalasi dari --agent-pki-dir")
	flags.StringVar(&o.file, "verify-license", "", "Verifikasi berkas lisensi offline dengan --agent-pki-dir")
	flags.Func("license-trust", "Kunci publik tepercaya ID=FILE_PEM; dapat diulang untuk rotasi", o.trust.Add)
	flags.Func("license-revocation", "Berkas revokasi bertanda tangan; dapat diulang", func(path string) error {
		if path == "" || len(o.revocations) >= 128 {
			return licensing.ErrInvalid
		}
		o.revocations = append(o.revocations, path)
		return nil
	})
}

func (o offlineLicense) requested() bool {
	return o.binding || o.file != "" || len(o.revocations) > 0
}

func (o offlineLicense) run(directory string, now time.Time, output io.Writer) error {
	switch {
	case directory == "":
		return errors.New("perintah lisensi memerlukan --agent-pki-dir")
	case o.binding && (o.file != "" || len(o.trust) > 0 || len(o.revocations) > 0):
		return errors.New("gunakan --license-binding terpisah dari verifikasi lisensi")
	case !o.binding && (o.file == "" || len(o.trust) == 0):
		return errors.New("lengkapi --verify-license dan setidaknya satu --license-trust ID=FILE_PEM")
	}
	key, err := agents.InstallationPublicKey(directory)
	if err != nil {
		return err
	}
	if o.binding {
		binding, err := licensing.InstallationBinding(key)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(output, binding)
		return err
	}
	publicKeys, err := o.trust.Load()
	if err != nil {
		return err
	}
	verifier, err := licensing.NewVerifier(publicKeys)
	if err != nil {
		return err
	}
	data, err := licensing.ReadArtifactFile(o.file)
	if err != nil {
		return err
	}
	var revoked [][]byte
	for _, path := range o.revocations {
		proof, err := licensing.ReadArtifactFile(path)
		if err != nil {
			return err
		}
		revoked = append(revoked, proof)
	}
	verified, err := verifier.Verify(data, key, now, revoked...)
	if err != nil {
		return err
	}
	if err = json.NewEncoder(output).Encode(struct {
		Status licensing.Status `json:"status"`
		Claims licensing.Claims `json:"claims"`
	}{verified.Status(), verified.Claims()}); err != nil {
		return err
	}
	if verified.Status() != licensing.Active {
		return fmt.Errorf("status lisensi %s", verified.Status())
	}
	return nil
}

func customerLicense(ctx context.Context, db *pgxpool.Pool, dir string, trust licensing.TrustFiles, origin, ca string) (*licensing.Customer, error) {
	key, err := agents.InstallationSigner(dir)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	var verifier *licensing.Verifier
	if len(trust) > 0 {
		keys, err := trust.Load()
		if err != nil {
			return nil, err
		}
		verifier, err = licensing.NewVerifier(keys)
		if err != nil {
			return nil, err
		}
	}
	var remote *licensing.OnlineClient
	if origin != "" {
		var roots []byte
		if ca != "" {
			file, err := os.Open(ca)
			if err != nil {
				return nil, err
			}
			roots, err = io.ReadAll(io.LimitReader(file, 256*1024+1))
			_ = file.Close()
			if err != nil {
				return nil, err
			}
			if len(roots) == 0 || len(roots) > 256*1024 {
				return nil, licensing.ErrInvalid
			}
		}
		remote, err = licensing.NewOnlineClient(origin, roots)
		if err != nil {
			return nil, err
		}
	}
	return licensing.NewCustomer(ctx, db, key, verifier, remote)
}
