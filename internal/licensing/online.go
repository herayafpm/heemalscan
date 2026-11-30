package licensing

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"time"
)

const (
	ChallengePath = "/v1/challenges"
	ActivatePath  = "/v1/activate"
	StatusPath    = "/v1/status"
)

type Challenge struct {
	Value string `json:"challenge"`
}
type Proof struct {
	Challenge string `json:"challenge"`
	PublicKey []byte `json:"installation_public_key"`
	Signature []byte `json:"signature"`
}
type ExchangeRequest struct {
	Proof   Proof  `json:"proof"`
	Subject string `json:"subject"`
}
type ExchangeResult struct {
	License    []byte `json:"license,omitempty"`
	Revocation []byte `json:"revocation,omitempty"`
}

func TokenHash(value string) ([]byte, error) {
	if len(value) != 43 {
		return nil, ErrInvalid
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(value)
	if err != nil || len(raw) != 32 {
		return nil, ErrInvalid
	}
	sum := sha256.Sum256(raw)
	return sum[:], nil
}

func proofMessage(path, challenge, subject string) []byte {
	sum := sha256.Sum256([]byte(subject))
	return append([]byte("HeemalScan/installation-proof/v1\x00"+path+"\x00"+challenge+"\x00"), sum[:]...)
}

func VerifyProof(path string, in ExchangeRequest) (string, []byte, error) {
	hash, err := TokenHash(in.Proof.Challenge)
	if err != nil {
		return "", nil, err
	}
	if path == ActivatePath {
		if _, err = TokenHash(in.Subject); err != nil {
			return "", nil, err
		}
	} else if path != StatusPath || !ValidLicenseID(in.Subject) {
		return "", nil, ErrInvalid
	}
	key := ed25519.PublicKey(in.Proof.PublicKey)
	if len(key) != ed25519.PublicKeySize || len(in.Proof.Signature) != ed25519.SignatureSize ||
		!ed25519.Verify(key, proofMessage(path, in.Proof.Challenge, in.Subject), in.Proof.Signature) {
		return "", nil, ErrSignature
	}
	binding, err := InstallationBinding(key)
	return binding, hash, err
}

type OnlineClient struct {
	origin string
	client *http.Client
}

func NewOnlineClient(origin string, ca []byte) (*OnlineClient, error) {
	address, err := url.Parse(origin)
	if err != nil || address.Scheme != "https" || address.Hostname() == "" || address.User != nil ||
		address.RawQuery != "" || address.ForceQuery || address.Fragment != "" || (address.Path != "" && address.Path != "/") {
		return nil, ErrInvalid
	}
	tlsSettings := &tls.Config{MinVersion: tls.VersionTLS12}
	if len(ca) > 0 {
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM(ca) {
			return nil, ErrInvalid
		}
		tlsSettings.RootCAs = roots
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = tlsSettings
	client := &http.Client{Transport: transport, Timeout: 8 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &OnlineClient{origin: "https://" + address.Host, client: client}, nil
}

func (o *OnlineClient) exchange(ctx context.Context, path, subject string, key ed25519.PrivateKey) (ExchangeResult, error) {
	var result ExchangeResult
	var challenge Challenge
	if err := o.post(ctx, ChallengePath, struct{}{}, &challenge); err != nil {
		return result, err
	}
	if _, err := TokenHash(challenge.Value); err != nil {
		return result, ErrRemote
	}
	in := ExchangeRequest{Subject: subject, Proof: Proof{
		Challenge: challenge.Value, PublicKey: key.Public().(ed25519.PublicKey), Signature: ed25519.Sign(key, proofMessage(path, challenge.Value, subject)),
	}}
	err := o.post(ctx, path, in, &result)
	return result, err
}

func (o *OnlineClient) post(ctx context.Context, path string, in, out any) error {
	data, err := json.Marshal(in)
	if err != nil {
		return err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, o.origin+path, bytes.NewReader(data))
	if err != nil {
		return ErrRemote
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := o.client.Do(request)
	if err != nil {
		return ErrRemote
	}
	defer response.Body.Close()
	switch response.StatusCode {
	case http.StatusOK:
	case http.StatusConflict:
		return ErrCode
	default:
		return ErrRemote
	}
	result, err := io.ReadAll(io.LimitReader(response.Body, 3*MaxArtifactBytes+1))
	if err != nil || len(result) > 3*MaxArtifactBytes || json.Unmarshal(result, out) != nil {
		return ErrRemote
	}
	return nil
}
