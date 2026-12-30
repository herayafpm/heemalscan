package agentclient

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/herayafpm/heemalscan/internal/licensing"
)

type HTTPError struct {
	Status int
	Code   string
}

func (e HTTPError) Error() string {
	if e.Code == "agent_protocol_incompatible" {
		return "versi protokol pekerjaan agent tidak didukung pusat"
	}
	return fmt.Sprintf("pusat menolak permintaan agent (HTTP %d)", e.Status)
}

func HTTPSOrigin(value string) (string, error) {
	endpoint, err := url.Parse(value)
	if err != nil || endpoint == nil || endpoint.Scheme != "https" || endpoint.Hostname() == "" ||
		endpoint.User != nil || endpoint.RawQuery != "" || endpoint.ForceQuery || endpoint.Fragment != "" ||
		(endpoint.Path != "" && endpoint.Path != "/") {
		return "", errors.New("alamat pusat harus berupa origin HTTPS")
	}
	return "https://" + endpoint.Host, nil
}

func connection(serverCA string, certificate *tls.Certificate) (*http.Client, error) {
	settings := &tls.Config{MinVersion: tls.VersionTLS12}
	if serverCA != "" {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(serverCA)) {
			return nil, errors.New("CA HTTPS pusat tidak valid")
		}
		settings.RootCAs = pool
	}
	if certificate != nil {
		settings.Certificates = []tls.Certificate{*certificate}
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = settings
	return &http.Client{
		Transport: transport, Timeout: 15 * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

func post(ctx context.Context, address, path string, client *http.Client, input, output any) error {
	status, err := exchange(ctx, address, http.MethodPost, path, client, input, output)
	if err == nil && status == http.StatusNoContent {
		return errors.New("pusat mengirim respons kosong")
	}
	return err
}

func exchange(ctx context.Context, address, method, path string, client *http.Client, input, output any) (int, error) {
	return exchangeLimit(ctx, address, method, path, client, input, output, 128*1024)
}

func exchangeLimit(ctx context.Context, address, method, path string, client *http.Client, input, output any, limit int64) (int, error) {
	address, err := HTTPSOrigin(address)
	if err != nil {
		return 0, err
	}
	defer client.CloseIdleConnections()
	var body io.Reader
	if input != nil {
		payload, err := json.Marshal(input)
		if err != nil {
			return 0, err
		}
		body = bytes.NewReader(payload)
	}
	request, err := http.NewRequestWithContext(ctx, method, address+path, body)
	if err != nil {
		return 0, errors.New("gagal menyiapkan permintaan agent")
	}
	if input != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set(agentlink.ProtocolHeader, agentlink.ProtocolVersion)
	response, err := client.Do(request)
	if err != nil {
		return 0, fmt.Errorf("koneksi HTTPS agent gagal: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusNoContent {
		return response.StatusCode, nil
	}
	if response.StatusCode != http.StatusOK && response.StatusCode != http.StatusCreated {
		var body struct {
			Code string `json:"code"`
		}
		_ = json.NewDecoder(io.LimitReader(response.Body, 4096)).Decode(&body)
		return response.StatusCode, HTTPError{Status: response.StatusCode, Code: body.Code}
	}
	if output == nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, limit+1))
		return response.StatusCode, nil
	}
	contents, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err != nil || int64(len(contents)) > limit || json.Unmarshal(contents, output) != nil {
		return response.StatusCode, errors.New("respons dari pusat tidak valid")
	}
	return response.StatusCode, nil
}

func newKey() (string, ed25519.PrivateKey, error) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return "", nil, err
	}
	return agentlink.PEM("PRIVATE KEY", der), key, nil
}

func Enroll(ctx context.Context, server, serverCA, name, version, token string, trust map[string]ed25519.PublicKey) (State, error) {
	server, err := HTTPSOrigin(server)
	if err != nil {
		return State{}, err
	}
	if len(token) != 43 || name == "" {
		return State{}, errors.New("token atau nama agent tidak valid")
	}
	verifier, err := licensing.NewVerifier(trust)
	if err != nil {
		return State{}, err
	}
	encoded, key, err := newKey()
	if err != nil {
		return State{}, err
	}
	csr, err := agentlink.CSR(key)
	if err != nil {
		return State{}, err
	}
	client, err := connection(serverCA, nil)
	if err != nil {
		return State{}, err
	}
	var issued agentlink.Certificate
	err = post(ctx, server, "/api/v1/agent-enrollments", client, agentlink.Enrollment{Token: token, Name: name, Version: version, CSR: csr}, &issued)
	if err != nil {
		return State{}, err
	}
	state := State{Server: server, ServerCA: serverCA, AgentID: issued.AgentID, AgentCA: issued.CA, Cert: issued.PEM, Key: encoded}
	_, _, err = state.validatedCertificate()
	if err != nil {
		return State{}, err
	}
	now := time.Now().UTC()
	license, err := verifier.VerifyAssignment(issued.AgentID, issued.Entitlement, now)
	if err != nil || license.Status() != licensing.Active {
		return State{}, errors.New("bukti lisensi pendaftaran agent tidak valid")
	}
	state.LicenseKeys, state.Entitlement = trust, issued.Entitlement
	state.LicenseSeenAt = latestTime(now, issued.Entitlement.CheckedAt)
	return state, nil
}

func (s State) validatedCertificate() (tls.Certificate, *x509.Certificate, error) {
	pair, err := tls.X509KeyPair([]byte(s.Cert), []byte(s.Key))
	if err != nil || len(pair.Certificate) != 1 || !agentlink.IDPattern.MatchString(s.AgentID) {
		return tls.Certificate{}, nil, errors.New("sertifikat atau identitas agent tidak valid")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil || leaf.Subject.CommonName != s.AgentID || leaf.IsCA {
		return tls.Certificate{}, nil, errors.New("sertifikat tidak cocok dengan identitas agent")
	}
	ca, err := agentlink.ParseCertificate(s.AgentCA)
	if err != nil || !ca.IsCA || ca.CheckSignatureFrom(ca) != nil {
		return tls.Certificate{}, nil, errors.New("CA identitas agent tidak valid")
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return tls.Certificate{}, nil, errors.New("sertifikat agent tidak berlaku")
	}
	return pair, leaf, nil
}

// HeartbeatPolicy carries server-selected runtime limits for the agent.
type HeartbeatPolicy struct {
	Interval              time.Duration
	SpoolQuotaMiB         int
	FullScanConcurrency   int
	FileWorkerConcurrency int
}

func Heartbeat(ctx context.Context, store *Store, state *State, version string) error {
	return HeartbeatWithMetrics(ctx, store, state, version, nil)
}

func HeartbeatWithMetrics(ctx context.Context, store *Store, state *State, version string, metrics *agentlink.AgentMetrics) error {
	_, err := HeartbeatWithPolicy(ctx, store, state, version, metrics)
	return err
}

// HeartbeatWithPolicy sends a heartbeat and returns the server-selected limits.
func HeartbeatWithPolicy(ctx context.Context, store *Store, state *State, version string, metrics *agentlink.AgentMetrics) (HeartbeatPolicy, error) {
	pair, _, err := state.validatedCertificate()
	if err != nil {
		return HeartbeatPolicy{}, err
	}
	if state.Sequence >= 9007199254740991 {
		return HeartbeatPolicy{}, errors.New("nomor heartbeat mencapai batas")
	}
	client, err := connection(state.ServerCA, &pair)
	if err != nil {
		return HeartbeatPolicy{}, err
	}
	state.Sequence++
	if err := store.Write(*state); err != nil {
		return HeartbeatPolicy{}, err
	}
	var ack agentlink.HeartbeatAck
	err = post(ctx, state.Server, "/agent/v1/heartbeat", client, agentlink.Heartbeat{Sequence: &state.Sequence, Version: version, Health: "online", Metrics: metrics}, &ack)
	policy := HeartbeatPolicy{Interval: heartbeatInterval(ack.HeartbeatSeconds)}
	if err != nil {
		return policy, err
	}
	changed := false
	if ack.SpoolQuotaMiB >= minSpoolQuotaMiB && ack.SpoolQuotaMiB <= maxSpoolQuotaMiB && ack.SpoolQuotaMiB != state.SpoolQuotaMiB {
		state.SpoolQuotaMiB = ack.SpoolQuotaMiB
		policy.SpoolQuotaMiB = ack.SpoolQuotaMiB
		changed = true
	} else if ack.SpoolQuotaMiB >= minSpoolQuotaMiB && ack.SpoolQuotaMiB <= maxSpoolQuotaMiB {
		policy.SpoolQuotaMiB = ack.SpoolQuotaMiB
	}
	if ack.FullScanConcurrency >= 1 && ack.FullScanConcurrency <= 16 {
		policy.FullScanConcurrency = ack.FullScanConcurrency
		if state.FullScanConcurrency != ack.FullScanConcurrency {
			state.FullScanConcurrency = ack.FullScanConcurrency
			changed = true
		}
	}
	if ack.FileWorkerConcurrency >= 1 && ack.FileWorkerConcurrency <= 32 {
		policy.FileWorkerConcurrency = ack.FileWorkerConcurrency
		if state.FileWorkerConcurrency != ack.FileWorkerConcurrency {
			state.FileWorkerConcurrency = ack.FileWorkerConcurrency
			changed = true
		}
	}
	if ack.FullScanConcurrency >= 1 && ack.FullScanConcurrency <= 16 {
		policy.FullScanConcurrency = ack.FullScanConcurrency
		if state.FullScanConcurrency != ack.FullScanConcurrency {
			state.FullScanConcurrency = ack.FullScanConcurrency
			changed = true
		}
	}
	if ack.FileWorkerConcurrency >= 1 && ack.FileWorkerConcurrency <= 32 {
		policy.FileWorkerConcurrency = ack.FileWorkerConcurrency
		if state.FileWorkerConcurrency != ack.FileWorkerConcurrency {
			state.FileWorkerConcurrency = ack.FileWorkerConcurrency
			changed = true
		}
	}
	if ack.Entitlement != nil && len(state.LicenseKeys) > 0 {
		if err = state.acceptEntitlement(ack.Entitlement, time.Now().UTC()); err != nil {
			return policy, err
		}
		changed = true
	}
	if changed {
		return policy, store.Write(*state)
	}
	return policy, nil
}

func heartbeatInterval(seconds int) time.Duration {
	if seconds >= 5 && seconds <= 1800 {
		return time.Duration(seconds) * time.Second
	}
	return time.Minute
}

func Renew(ctx context.Context, store *Store, state *State) (bool, error) {
	pair, leaf, err := state.validatedCertificate()
	if err != nil {
		return false, err
	}
	if state.Pending == "" && time.Until(leaf.NotAfter) > agentlink.RenewBefore {
		return false, nil
	}
	if state.Pending == "" {
		pem, _, err := newKey()
		if err != nil {
			return false, err
		}
		state.Pending = pem
		if err := store.Write(*state); err != nil {
			return false, err
		}
	}
	key, err := agentlink.ParseKey(state.Pending)
	if err != nil {
		return false, errors.New("kunci rotasi lokal tidak valid")
	}
	csr, err := agentlink.CSR(key)
	if err != nil {
		return false, err
	}
	client, err := connection(state.ServerCA, &pair)
	if err != nil {
		return false, err
	}
	var issued agentlink.Certificate
	if err := post(ctx, state.Server, "/agent/v1/certificates/renew", client, agentlink.Renewal{CSR: csr}, &issued); err != nil {
		return false, err
	}
	if issued.AgentID != state.AgentID || strings.TrimSpace(issued.CA) != strings.TrimSpace(state.AgentCA) {
		return false, errors.New("identitas atau CA berubah saat rotasi")
	}
	next := *state
	next.Cert, next.Key, next.Pending = issued.PEM, state.Pending, ""
	_, replacement, err := next.validatedCertificate()
	if err != nil {
		return false, err
	}
	if !replacement.NotAfter.After(leaf.NotAfter) {
		return false, errors.New("sertifikat pengganti tidak memperpanjang masa berlaku")
	}
	if err := store.Write(next); err != nil {
		return false, err
	}
	*state = next
	return true, nil
}
