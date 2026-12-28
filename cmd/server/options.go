package main

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"time"

	"github.com/herayafpm/heemalscan/internal/advisories"
	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/herayafpm/heemalscan/internal/agents"
	"github.com/herayafpm/heemalscan/internal/buildinfo"
	"github.com/herayafpm/heemalscan/internal/licensing"
	"github.com/herayafpm/heemalscan/internal/uploads"
	"github.com/herayafpm/heemalscan/internal/workerbox"
)

type options struct {
	address           string
	version           bool
	protocol          bool
	issueBootstrap    bool
	keygen            bool
	tlsCert           string
	tlsKey            string
	agentListen       string
	agentPKI          string
	initAgentPKI      string
	checkListeners    bool
	maintenanceFile   string
	schemaPlan        string
	localLicense      offlineLicense
	updateTrust       licensing.TrustFiles
	licenseOrigin     string
	licenseCA         string
	advisoryOnline    bool
	advisoryPublicKey string
	uploadOptions     uploads.Options
	uploadUID         uint
	uploadGID         uint
}

func parseOptions() (*options, error) {
	o := &options{}
	flag.StringVar(&o.address, "listen", "127.0.0.1:8080", "Alamat loopback untuk pengembangan lokal")
	flag.BoolVar(&o.version, "version", false, "Cetak versi executable")
	flag.BoolVar(&o.protocol, "protocol-version", false, "Cetak versi protokol agent")
	flag.BoolVar(&o.issueBootstrap, "issue-bootstrap", false, "Terbitkan token admin pertama")
	flag.BoolVar(&o.keygen, "generate-auth-key", false, "Buat kunci autentikasi Base64")
	flag.StringVar(&o.tlsCert, "tls-cert", "", "File sertifikat TLS")
	flag.StringVar(&o.tlsKey, "tls-key", "", "File private key TLS")
	flag.StringVar(&o.agentListen, "agent-listen", "", "Alamat HTTPS khusus agent")
	flag.StringVar(&o.agentPKI, "agent-pki-dir", "", "Direktori PKI instalasi")
	flag.StringVar(&o.initAgentPKI, "init-agent-pki", "", "Buat PKI agent pada direktori baru")
	flag.BoolVar(&o.checkListeners, "check-listeners", false, "Periksa ketersediaan kedua alamat listener")
	flag.StringVar(&o.maintenanceFile, "maintenance-file", "", "Marker pemeliharaan privat operator")
	flag.StringVar(&o.schemaPlan, "schema-plan", "", "Daftar checksum migrasi yang diterima build ini")
	o.localLicense.register(flag.CommandLine)
	flag.Func("update-trust", "Kunci publik paket pembaruan ID=FILE_PEM; dapat diulang", o.updateTrust.Add)
	flag.StringVar(&o.licenseOrigin, "license-origin", "", "Origin HTTPS layanan aktivasi penerbit")
	flag.StringVar(&o.licenseCA, "license-ca", "", "CA HTTPS privat untuk layanan penerbit")
	flag.BoolVar(&o.advisoryOnline, "advisory-online", false, "Aktifkan pembaruan otomatis dari sumber OSV dan Canonical")
	flag.StringVar(&o.advisoryPublicKey, "advisory-public-key", "", "Kunci publik Ed25519 PEM yang dipercaya untuk paket advisori offline")
	flag.StringVar(&o.uploadOptions.Staging, "upload-staging-dir", "", "Direktori privat upload dashboard (0700)")
	flag.StringVar(&o.uploadOptions.Worker.Binary, "upload-worker-bin", "", "Binary worker Linux untuk scan upload")
	flag.StringVar(&o.uploadOptions.Worker.Cgroup, "upload-worker-cgroup", "", "Subgrup cgroup v2 khusus worker upload")
	flag.UintVar(&o.uploadUID, "upload-worker-uid", 0, "UID sistem khusus worker upload")
	flag.UintVar(&o.uploadGID, "upload-worker-gid", 0, "GID sistem khusus worker upload")
	flag.IntVar(&o.uploadOptions.FileMiB, "upload-max-mib", 100, "Ukuran upload per file dalam MiB")
	flag.IntVar(&o.uploadOptions.QuotaMiB, "upload-quota-mib", 1024, "Kuota total staging upload dalam MiB")
	flag.Parse()
	if flag.NArg() != 0 {
		return nil, errors.New("argumen tidak dikenal")
	}
	return o, nil
}

// early handles commands that exit before server configuration is validated.
func (o *options) early(stdout io.Writer) (bool, error) {
	if o.version {
		return true, json.NewEncoder(stdout).Encode(buildinfo.Current())
	}
	if o.protocol {
		_, err := fmt.Fprintln(stdout, agentlink.ProtocolVersion)
		return true, err
	}
	if o.localLicense.requested() {
		if o.keygen || o.initAgentPKI != "" || o.issueBootstrap || o.agentListen != "" {
			return true, errors.New("jalankan perintah lisensi offline secara terpisah")
		}
		return true, o.localLicense.run(o.agentPKI, time.Now(), stdout)
	}
	if o.keygen {
		_, err := fmt.Fprintln(stdout, generateAuthKey())
		return true, err
	}
	if o.initAgentPKI != "" {
		return true, agents.GeneratePKI(o.initAgentPKI)
	}
	return false, nil
}

type prepared struct {
	options       *options
	databaseURL   string
	advisoryKey   ed25519.PublicKey
	authority     *agents.Authority
	uploadEnabled bool
}

func (o *options) prepare() (*prepared, error) {
	databaseURL := os.Getenv("HEEMALSCAN_DATABASE_URL")
	if len(o.updateTrust) > 0 && (databaseURL == "" || o.issueBootstrap || o.agentPKI == "") {
		return nil, errors.New("pembaruan bertanda tangan memerlukan PostgreSQL, TLS dan PKI instalasi")
	}
	if (len(o.localLicense.trust) > 0 || o.licenseOrigin != "" || o.licenseCA != "") &&
		(databaseURL == "" || o.issueBootstrap || o.agentPKI == "") {
		return nil, errors.New("konfigurasi lisensi memerlukan PostgreSQL, TLS, dan --agent-pki-dir")
	}
	if o.licenseCA != "" && o.licenseOrigin == "" {
		return nil, errors.New("--license-ca memerlukan --license-origin")
	}
	if (o.advisoryOnline || o.advisoryPublicKey != "") && (databaseURL == "" || o.issueBootstrap) {
		return nil, errors.New("pembaruan advisori memerlukan PostgreSQL dan TLS")
	}
	var advisoryKey ed25519.PublicKey
	if o.advisoryPublicKey != "" {
		var err error
		advisoryKey, err = advisories.ReadPublicKey(o.advisoryPublicKey)
		if err != nil {
			return nil, errors.New("kunci publik paket advisori tidak dapat dimuat")
		}
	}
	uploadEnabled := o.uploadOptions.Staging != "" || o.uploadOptions.Worker.Binary != "" || o.uploadOptions.Worker.Cgroup != "" || o.uploadUID != 0 || o.uploadGID != 0
	if uploadEnabled {
		if err := workerbox.PrepareController(); err != nil {
			return nil, err
		}
		if databaseURL == "" || o.issueBootstrap || o.uploadUID >= math.MaxUint32 || o.uploadGID >= math.MaxUint32 {
			return nil, errors.New("upload dashboard memerlukan PostgreSQL, TLS, dan UID/GID worker Linux")
		}
		o.uploadOptions.Worker = workerbox.Options{Binary: o.uploadOptions.Worker.Binary, Cgroup: o.uploadOptions.Worker.Cgroup,
			UID: uint32(o.uploadUID), GID: uint32(o.uploadGID), CPUPercent: 50, MemoryMiB: 512, Timeout: 60 * time.Second, DiskGiB: 1, DiskPercent: 10}
	}
	if (o.agentListen != "" && o.agentPKI == "") || (o.agentPKI != "" && (databaseURL == "" || o.issueBootstrap)) {
		return nil, errors.New("listener agent memerlukan --agent-listen, --agent-pki-dir, PostgreSQL, dan TLS")
	}
	var authority *agents.Authority
	if o.agentListen != "" {
		host, _, err := net.SplitHostPort(o.agentListen)
		if err != nil || net.ParseIP(host) == nil {
			return nil, errors.New("alamat listener agent harus berupa IP dan port")
		}
		authority, err = agents.LoadAuthority(o.agentPKI)
		if err != nil {
			return nil, err
		}
	}
	if o.issueBootstrap && databaseURL == "" {
		return nil, errors.New("tetapkan HEEMALSCAN_DATABASE_URL untuk menerbitkan token bootstrap")
	}
	if !o.issueBootstrap && ((o.tlsCert == "") != (o.tlsKey == "") || (databaseURL != "" && o.tlsCert == "")) {
		return nil, errors.New("konfigurasikan --tls-cert dan --tls-key untuk mode autentikasi")
	}
	return &prepared{options: o, databaseURL: databaseURL, advisoryKey: advisoryKey, authority: authority, uploadEnabled: uploadEnabled}, nil
}
