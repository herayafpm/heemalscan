// Package gitrepos manages encrypted Git credentials, repository definitions, and agent host allowlists.
package gitrepos

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/herayafpm/heemalscan/internal/auth"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/ssh"
)

var (
	ErrInvalid            = errors.New("invalid git input")
	ErrForbidden          = errors.New("git access denied")
	ErrUnauthorized       = errors.New("git webhook signature invalid")
	ErrNotFound           = errors.New("git resource not found")
	ErrConflict           = errors.New("git state conflict")
	ErrHostNotAllowed     = errors.New("git host requires allowlist")
	ErrServiceUnavailable = errors.New("git service unavailable")
)

var (
	hostnamePattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$`)
	usernamePattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	branchPattern   = regexp.MustCompile(`^[A-Za-z0-9._/-]{1,255}$`)
)

const (
	credentialAADPrefix = "heemalscan/git-credential/v1:"
	maxCredentialSecret = 65536
	maxAllowlistHosts   = 64
)

type Service struct {
	db           *pgxpool.Pool
	aead         cipher.AEAD
	githubAPI    string
	gitlabAPI    string
	bitbucketAPI string
	githubClient *http.Client
}

type Credential struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	Kind        string     `json:"kind"`
	Username    string     `json:"username"`
	Last4       string     `json:"last4"`
	Fingerprint string     `json:"fingerprint"`
	CreatedAt   time.Time  `json:"created_at"`
	RotatedAt   *time.Time `json:"rotated_at,omitempty"`
	RevokedAt   *time.Time `json:"revoked_at,omitempty"`
}

type CreateCredentialRequest struct {
	Name     string `json:"name"`
	Kind     string `json:"kind"`
	Username string `json:"username"`
	Secret   string `json:"secret"`
}

type RotateCredentialRequest struct {
	Secret string `json:"secret"`
}

type Repository struct {
	ID                 string     `json:"id"`
	AgentID            string     `json:"agent_id"`
	Name               string     `json:"name"`
	URL                string     `json:"url"`
	DefaultBranch      string     `json:"default_branch"`
	CredentialID       string     `json:"credential_id"`
	PRProvider         string     `json:"pr_provider"`
	WebhookEnabled     bool       `json:"webhook_enabled"`
	ScanIntervalMin    int        `json:"scan_interval_minutes"`
	HistoryCommitLimit int        `json:"history_commit_limit"`
	ScanRetentionDays  int        `json:"scan_retention_days"`
	CreatedAt          time.Time  `json:"created_at"`
	UpdatedAt          time.Time  `json:"updated_at"`
	DisabledAt         *time.Time `json:"disabled_at,omitempty"`
}

type CreateRepositoryRequest struct {
	AgentID            string `json:"agent_id"`
	Name               string `json:"name"`
	URL                string `json:"url"`
	CredentialID       string `json:"credential_id"`
	DefaultBranch      string `json:"default_branch"`
	PRProvider         string `json:"pr_provider"`
	ScanIntervalMin    int    `json:"scan_interval_minutes"`
	HistoryCommitLimit int    `json:"history_commit_limit"`
	ScanRetentionDays  int    `json:"scan_retention_days"`
}

type UpdateRepositoryRequest struct {
	Name               string `json:"name"`
	URL                string `json:"url"`
	CredentialID       string `json:"credential_id"`
	DefaultBranch      string `json:"default_branch"`
	PRProvider         string `json:"pr_provider"`
	ScanIntervalMin    int    `json:"scan_interval_minutes"`
	HistoryCommitLimit int    `json:"history_commit_limit"`
	ScanRetentionDays  int    `json:"scan_retention_days"`
}

type GitGrant struct {
	UserID     string `json:"user_id"`
	Login      string `json:"login"`
	Role       string `json:"role"`
	Capability string `json:"capability"`
}

type GitGrantList struct {
	Items []GitGrant `json:"items"`
}

type GitGrantInput struct {
	UserID     string `json:"user_id"`
	Capability string `json:"capability"`
}

type UpdateGitGrantsRequest struct {
	Items []GitGrantInput `json:"items"`
}

type CredentialList struct {
	Items []Credential `json:"items"`
}

type RepositoryList struct {
	Items []Repository `json:"items"`
}

type AgentAllowlist struct {
	AgentID string   `json:"agent_id"`
	Hosts   []string `json:"hosts"`
}

type UpdateAllowlistRequest struct {
	Hosts []string `json:"hosts"`
}

type RepositoryURL struct {
	Scheme            string
	Host              string
	Port              string
	Username          string
	NormalizedURL     string
	RequiresAllowlist bool
}

func New(db *pgxpool.Pool, installationKey []byte) (*Service, error) {
	if len(installationKey) != 32 {
		return nil, ErrInvalid
	}
	derived := hmac.New(sha256.New, installationKey)
	derived.Write([]byte("heemalscan/git-credentials/v1"))
	block, err := aes.NewCipher(derived.Sum(nil))
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Service{db: db, aead: aead, githubAPI: defaultGitHubAPI,
		gitlabAPI: defaultGitLabAPI, bitbucketAPI: defaultBitbucketAPI,
		githubClient: &http.Client{Timeout: 10 * time.Second}}, nil
}

const (
	defaultGitHubAPI    = "https://api.github.com"
	defaultGitLabAPI    = "https://gitlab.com/api/v4"
	defaultBitbucketAPI = "https://api.bitbucket.org/2.0"
)

func (s *Service) RequireSchema(ctx context.Context) error {
	var version int
	return s.db.QueryRow(ctx, `SELECT version FROM heemalscan.schema_migrations
		WHERE version=33 AND name='0033_additional_ecosystems.sql'`).Scan(&version)
}

func activeAdmin(ctx context.Context, tx pgx.Tx, actor auth.Principal) error {
	if actor.Role != auth.Admin {
		return ErrForbidden
	}
	var id string
	err := tx.QueryRow(ctx, `SELECT id::text FROM heemalscan.users
		WHERE id=$1 AND role_code='admin' AND disabled_at IS NULL FOR SHARE`, actor.UserID).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrForbidden
	}
	return err
}

func requireAdmin(actor auth.Principal) error {
	if actor.Role != auth.Admin {
		return ErrForbidden
	}
	return nil
}

func validName(raw string) (string, bool) {
	name := strings.TrimSpace(raw)
	if name == "" || !utf8.ValidString(name) || utf8.RuneCountInString(name) > 128 ||
		strings.IndexFunc(name, unicode.IsControl) >= 0 {
		return "", false
	}
	return name, true
}

func validUsername(raw string) (string, bool) {
	username := strings.TrimSpace(raw)
	if username == "" {
		return "", true
	}
	if !utf8.ValidString(username) || len(username) > 128 || strings.IndexFunc(username, unicode.IsControl) >= 0 {
		return "", false
	}
	return username, true
}

func validSecret(kind, secret string) bool {
	if !utf8.ValidString(secret) || len(secret) > maxCredentialSecret {
		return false
	}
	switch kind {
	case "token":
		if len(secret) < 8 || len(secret) > 4096 {
			return false
		}
		for _, r := range secret {
			if r <= 0x20 || r == 0x7f {
				return false
			}
		}
		return true
	case "ssh_key":
		if len(secret) < 64 || len(secret) > maxCredentialSecret {
			return false
		}
		key, err := ssh.ParseRawPrivateKey([]byte(secret))
		return err == nil && key != nil
	default:
		return false
	}
}

func validKind(kind string) bool {
	return kind == "token" || kind == "ssh_key"
}

func validPRProvider(provider string) bool {
	switch provider {
	case "", "auto", "github", "gitlab", "bitbucket_cloud", "bitbucket_server":
		return true
	default:
		return false
	}
}

func normalizeBranch(raw string) (string, bool) {
	branch := strings.TrimSpace(raw)
	if branch == "" {
		return "", true
	}
	if !utf8.ValidString(branch) || !branchPattern.MatchString(branch) ||
		strings.Contains(branch, "..") || strings.Contains(branch, "//") ||
		strings.HasPrefix(branch, "/") || strings.HasSuffix(branch, "/") ||
		strings.HasPrefix(branch, "-") || strings.HasSuffix(branch, ".") ||
		strings.Contains(branch, ".lock") {
		return "", false
	}
	return branch, true
}

func (s *Service) seal(kind, secret string) ([]byte, error) {
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return s.aead.Seal(nonce, nonce, []byte(secret), []byte(credentialAADPrefix+kind)), nil
}

func (s *Service) open(kind string, value []byte) (string, error) {
	size := s.aead.NonceSize()
	if len(value) < size+s.aead.Overhead() {
		return "", ErrInvalid
	}
	plain, err := s.aead.Open(nil, value[:size], value[size:], []byte(credentialAADPrefix+kind))
	if err != nil {
		return "", ErrInvalid
	}
	return string(plain), nil
}

func credentialMetadata(kind, secret string) (string, string) {
	digest := sha256.Sum256([]byte(secret))
	last4 := ""
	if kind == "token" {
		runes := []rune(secret)
		last4 = string(runes[len(runes)-4:])
	}
	return last4, hex.EncodeToString(digest[:])
}

func isPrivateIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsUnspecified() || ip.IsMulticast() {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		// Carrier-grade NAT 100.64.0.0/10 is not reachable as a public Git server.
		return v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127
	}
	return false
}

func hostRequiresAllowlist(host string) bool {
	if host == "localhost" || host == "metadata" || host == "metadata.google.internal" ||
		host == "instance-data" || strings.HasSuffix(host, ".localhost") ||
		strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") ||
		strings.HasSuffix(host, ".home.arpa") || !strings.Contains(host, ".") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return isPrivateIP(ip)
	}
	return false
}

func ParseRepositoryURL(raw string) (RepositoryURL, error) {
	var parsed RepositoryURL
	if raw == "" || raw != strings.TrimSpace(raw) || len(raw) > 2048 || !utf8.ValidString(raw) ||
		strings.IndexFunc(raw, func(r rune) bool { return unicode.IsControl(r) }) >= 0 {
		return parsed, ErrInvalid
	}
	u, err := url.Parse(raw)
	if err != nil || u.Opaque != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return parsed, ErrInvalid
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && scheme != "ssh" {
		return parsed, ErrInvalid
	}
	host := strings.ToLower(u.Hostname())
	if host == "" || len(host) > 253 || strings.Contains(host, "%") {
		return parsed, ErrInvalid
	}
	if ip := net.ParseIP(host); ip != nil {
		host = ip.String()
	} else if !hostnamePattern.MatchString(host) {
		return parsed, ErrInvalid
	}
	username := ""
	if u.User != nil {
		username = u.User.Username()
		if _, hasPassword := u.User.Password(); hasPassword {
			return parsed, ErrInvalid
		}
		if scheme == "https" && username != "" {
			return parsed, ErrInvalid
		}
		if scheme == "ssh" && !usernamePattern.MatchString(username) {
			return parsed, ErrInvalid
		}
	}
	port := u.Port()
	if port != "" {
		number, err := strconv.Atoi(port)
		if err != nil || number < 1 || number > 65535 {
			return parsed, ErrInvalid
		}
		port = strconv.Itoa(number)
		if (scheme == "https" && port == "443") || (scheme == "ssh" && port == "22") {
			port = ""
		}
	}
	path := strings.TrimSuffix(u.Path, "/")
	if path == "" || path == "/" || !strings.HasPrefix(path, "/") ||
		strings.ContainsAny(path, "\\\x00\r\n") || strings.Contains(path, "//") {
		return parsed, ErrInvalid
	}
	for _, segment := range strings.Split(strings.TrimPrefix(path, "/"), "/") {
		if segment == "" || segment == "." || segment == ".." {
			return parsed, ErrInvalid
		}
	}
	hostPort := host
	if port != "" {
		hostPort = net.JoinHostPort(host, port)
	} else if strings.Contains(host, ":") {
		hostPort = "[" + host + "]"
	}
	normalized := url.URL{Scheme: scheme, Host: hostPort, Path: path}
	if scheme == "ssh" && username != "" {
		normalized.User = url.User(username)
	}
	parsed = RepositoryURL{
		Scheme:            scheme,
		Host:              host,
		Port:              port,
		Username:          username,
		NormalizedURL:     normalized.String(),
		RequiresAllowlist: hostRequiresAllowlist(host),
	}
	return parsed, nil
}

func NormalizeAllowlistHost(raw string) (string, bool) {
	host := strings.TrimSpace(raw)
	if host == "" || !utf8.ValidString(host) || len(host) > 253 || strings.IndexFunc(host, unicode.IsControl) >= 0 {
		return "", false
	}
	host = strings.ToLower(host)
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = host[1 : len(host)-1]
	}
	if strings.Contains(host, "%") || strings.ContainsAny(host, "/\\*") {
		return "", false
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.String(), true
	}
	if strings.Contains(host, ":") || !hostnamePattern.MatchString(host) {
		return "", false
	}
	return host, true
}

func scanCredential(row pgx.Row) (Credential, error) {
	var item Credential
	var rotated, revoked *time.Time
	err := row.Scan(&item.ID, &item.Name, &item.Kind, &item.Username, &item.Last4,
		&item.Fingerprint, &item.CreatedAt, &rotated, &revoked)
	if errors.Is(err, pgx.ErrNoRows) {
		return Credential{}, ErrNotFound
	}
	if err != nil {
		return Credential{}, err
	}
	item.RotatedAt = rotated
	item.RevokedAt = revoked
	return item, nil
}

func scanRepository(row pgx.Row) (Repository, error) {
	var item Repository
	var disabled *time.Time
	err := row.Scan(&item.ID, &item.AgentID, &item.Name, &item.URL, &item.DefaultBranch,
		&item.CredentialID, &item.PRProvider, &item.WebhookEnabled, &item.ScanIntervalMin, &item.HistoryCommitLimit,
		&item.ScanRetentionDays, &item.CreatedAt, &item.UpdatedAt, &disabled)
	if errors.Is(err, pgx.ErrNoRows) {
		return Repository{}, ErrNotFound
	}
	if err != nil {
		return Repository{}, err
	}
	item.DisabledAt = disabled
	return item, nil
}

func (s *Service) CreateCredential(ctx context.Context, actor auth.Principal, request CreateCredentialRequest, correlation string) (Credential, error) {
	if err := requireAdmin(actor); err != nil {
		return Credential{}, err
	}
	name, ok := validName(request.Name)
	if !ok || !validKind(request.Kind) {
		return Credential{}, ErrInvalid
	}
	username, ok := validUsername(request.Username)
	if !ok || !validSecret(request.Kind, request.Secret) {
		return Credential{}, ErrInvalid
	}
	ciphertext, err := s.seal(request.Kind, request.Secret)
	if err != nil {
		return Credential{}, err
	}
	last4, fingerprint := credentialMetadata(request.Kind, request.Secret)
	var result Credential
	err = pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		if err := activeAdmin(ctx, tx, actor); err != nil {
			return err
		}
		var err error
		result, err = scanCredential(tx.QueryRow(ctx, `INSERT INTO heemalscan.git_credentials
			(name,kind,username,secret_ciphertext,last4,fingerprint,created_by)
			VALUES($1,$2,$3,$4,$5,$6,$7)
			RETURNING id::text,name,kind,username,last4,fingerprint,created_at,rotated_at,revoked_at`,
			name, request.Kind, username, ciphertext, last4, fingerprint, actor.UserID))
		var postgres *pgconn.PgError
		if errors.As(err, &postgres) && postgres.Code == "23505" {
			return ErrConflict
		}
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO heemalscan.audit_events(correlation_id,actor_id,action,object_type,object_id,outcome,redacted_details)
			VALUES($1,$2,'git.credential.created','git_credential',$3,'success',jsonb_build_object('name',$4::text,'kind',$5::text))`,
			correlation, actor.UserID, result.ID, result.Name, result.Kind)
		return err
	})
	return result, err
}

func (s *Service) ListCredentials(ctx context.Context, actor auth.Principal) (CredentialList, error) {
	if err := requireAdmin(actor); err != nil {
		return CredentialList{}, err
	}
	rows, err := s.db.Query(ctx, `SELECT id::text,name,kind,username,last4,fingerprint,created_at,rotated_at,revoked_at
		FROM heemalscan.git_credentials WHERE revoked_at IS NULL ORDER BY created_at DESC, id`)
	if err != nil {
		return CredentialList{}, err
	}
	defer rows.Close()
	result := CredentialList{Items: []Credential{}}
	for rows.Next() {
		item, err := scanCredential(rows)
		if err != nil {
			return CredentialList{}, err
		}
		result.Items = append(result.Items, item)
	}
	return result, rows.Err()
}

func (s *Service) RotateCredential(ctx context.Context, actor auth.Principal, id string, request RotateCredentialRequest, correlation string) (Credential, error) {
	if err := requireAdmin(actor); err != nil {
		return Credential{}, err
	}
	if !agentlink.IDPattern.MatchString(id) || len(request.Secret) > maxCredentialSecret {
		return Credential{}, ErrInvalid
	}
	var result Credential
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		if err := activeAdmin(ctx, tx, actor); err != nil {
			return err
		}
		var kind string
		err := tx.QueryRow(ctx, `SELECT kind FROM heemalscan.git_credentials
			WHERE id=$1 AND revoked_at IS NULL FOR UPDATE`, id).Scan(&kind)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if !validSecret(kind, request.Secret) {
			return ErrInvalid
		}
		ciphertext, err := s.seal(kind, request.Secret)
		if err != nil {
			return err
		}
		last4, fingerprint := credentialMetadata(kind, request.Secret)
		result, err = scanCredential(tx.QueryRow(ctx, `UPDATE heemalscan.git_credentials
			SET secret_ciphertext=$2,last4=$3,fingerprint=$4,rotated_at=clock_timestamp()
			WHERE id=$1 AND revoked_at IS NULL
			RETURNING id::text,name,kind,username,last4,fingerprint,created_at,rotated_at,revoked_at`,
			id, ciphertext, last4, fingerprint))
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO heemalscan.audit_events(correlation_id,actor_id,action,object_type,object_id,outcome)
			VALUES($1,$2,'git.credential.rotated','git_credential',$3,'success')`,
			correlation, actor.UserID, id)
		return err
	})
	return result, err
}

func (s *Service) RevokeCredential(ctx context.Context, actor auth.Principal, id, correlation string) error {
	if err := requireAdmin(actor); err != nil {
		return err
	}
	if !agentlink.IDPattern.MatchString(id) {
		return ErrInvalid
	}
	return pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		if err := activeAdmin(ctx, tx, actor); err != nil {
			return err
		}
		var inUse bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM heemalscan.git_repositories
			WHERE credential_id=$1 AND disabled_at IS NULL)`, id).Scan(&inUse); err != nil {
			return err
		}
		if inUse {
			return ErrConflict
		}
		tag, err := tx.Exec(ctx, `UPDATE heemalscan.git_credentials SET revoked_at=clock_timestamp()
			WHERE id=$1 AND revoked_at IS NULL`, id)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			var exists bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM heemalscan.git_credentials WHERE id=$1)`, id).Scan(&exists); err != nil {
				return err
			}
			if exists {
				return ErrConflict
			}
			return ErrNotFound
		}
		_, err = tx.Exec(ctx, `INSERT INTO heemalscan.audit_events(correlation_id,actor_id,action,object_type,object_id,outcome)
			VALUES($1,$2,'git.credential.revoked','git_credential',$3,'success')`,
			correlation, actor.UserID, id)
		return err
	})
}

func (s *Service) CreateRepository(ctx context.Context, actor auth.Principal, request CreateRepositoryRequest, correlation string) (Repository, error) {
	if err := requireAdmin(actor); err != nil {
		return Repository{}, err
	}
	name, ok := validName(request.Name)
	if !ok || !agentlink.IDPattern.MatchString(request.AgentID) {
		return Repository{}, ErrInvalid
	}
	if request.CredentialID != "" && !agentlink.IDPattern.MatchString(request.CredentialID) {
		return Repository{}, ErrInvalid
	}
	branch, ok := normalizeBranch(request.DefaultBranch)
	if !ok || !validPRProvider(request.PRProvider) {
		return Repository{}, ErrInvalid
	}
	if request.HistoryCommitLimit == 0 {
		request.HistoryCommitLimit = 100
	}
	if request.HistoryCommitLimit < 1 || request.HistoryCommitLimit > 100 ||
		(request.ScanIntervalMin != 0 && (request.ScanIntervalMin < 5 || request.ScanIntervalMin > 10080)) ||
		request.ScanRetentionDays < 0 || request.ScanRetentionDays > 3650 {
		return Repository{}, ErrInvalid
	}
	parsed, err := ParseRepositoryURL(request.URL)
	if err != nil {
		return Repository{}, ErrInvalid
	}
	var result Repository
	err = pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		if err := activeAdmin(ctx, tx, actor); err != nil {
			return err
		}
		var agentID string
		err := tx.QueryRow(ctx, `SELECT id::text FROM heemalscan.agents
			WHERE id=$1 AND revoked_at IS NULL FOR SHARE`, request.AgentID).Scan(&agentID)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if request.CredentialID != "" {
			var kind string
			var revoked *time.Time
			err := tx.QueryRow(ctx, `SELECT kind,revoked_at FROM heemalscan.git_credentials
				WHERE id=$1 FOR SHARE`, request.CredentialID).Scan(&kind, &revoked)
			if errors.Is(err, pgx.ErrNoRows) || (err == nil && revoked != nil) {
				return ErrNotFound
			}
			if err != nil {
				return err
			}
			if (kind == "token" && parsed.Scheme != "https") || (kind == "ssh_key" && parsed.Scheme != "ssh") {
				return ErrInvalid
			}
		}
		if parsed.RequiresAllowlist {
			var allowed bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM heemalscan.git_agent_allowed_hosts
				WHERE agent_id=$1 AND host=$2)`, request.AgentID, parsed.Host).Scan(&allowed); err != nil {
				return err
			}
			if !allowed {
				return ErrHostNotAllowed
			}
		}
		var credentialID any
		if request.CredentialID != "" {
			credentialID = request.CredentialID
		}
		provider := request.PRProvider
		if provider == "" {
			provider = "auto"
		}
		result, err = scanRepository(tx.QueryRow(ctx, `INSERT INTO heemalscan.git_repositories
			(agent_id,name,url,normalized_url,credential_id,default_branch,pr_provider,scan_interval_minutes,history_commit_limit,scan_retention_days,created_by)
			VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
			RETURNING id::text,agent_id::text,name,url,default_branch,COALESCE(credential_id::text,''),pr_provider,webhook_enabled,
				scan_interval_minutes,history_commit_limit,scan_retention_days,created_at,updated_at,disabled_at`,
			request.AgentID, name, request.URL, parsed.NormalizedURL, credentialID, branch, provider,
			request.ScanIntervalMin, request.HistoryCommitLimit, request.ScanRetentionDays, actor.UserID))
		var postgres *pgconn.PgError
		if errors.As(err, &postgres) && postgres.Code == "23505" {
			return ErrConflict
		}
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO heemalscan.audit_events(correlation_id,actor_id,action,object_type,object_id,outcome,redacted_details)
			VALUES($1,$2,'git.repository.created','git_repository',$3,'success',jsonb_build_object('host',$4::text,'agent_id',$5::text))`,
			correlation, actor.UserID, result.ID, parsed.Host, request.AgentID)
		return err
	})
	return result, err
}

func (s *Service) ListRepositories(ctx context.Context, actor auth.Principal) (RepositoryList, error) {
	if err := requireAdmin(actor); err != nil {
		return RepositoryList{}, err
	}
	rows, err := s.db.Query(ctx, `SELECT id::text,agent_id::text,name,url,default_branch,COALESCE(credential_id::text,''),
		pr_provider,webhook_enabled,scan_interval_minutes,history_commit_limit,scan_retention_days,created_at,updated_at,disabled_at
		FROM heemalscan.git_repositories
		WHERE disabled_at IS NULL ORDER BY created_at DESC, id`)
	if err != nil {
		return RepositoryList{}, err
	}
	defer rows.Close()
	result := RepositoryList{Items: []Repository{}}
	for rows.Next() {
		item, err := scanRepository(rows)
		if err != nil {
			return RepositoryList{}, err
		}
		result.Items = append(result.Items, item)
	}
	return result, rows.Err()
}

func (s *Service) GetRepository(ctx context.Context, actor auth.Principal, id string) (Repository, error) {
	if err := requireAdmin(actor); err != nil {
		return Repository{}, err
	}
	if !agentlink.IDPattern.MatchString(id) {
		return Repository{}, ErrInvalid
	}
	return scanRepository(s.db.QueryRow(ctx, `SELECT id::text,agent_id::text,name,url,default_branch,
		COALESCE(credential_id::text,''),pr_provider,webhook_enabled,scan_interval_minutes,history_commit_limit,
		scan_retention_days,created_at,updated_at,disabled_at
		FROM heemalscan.git_repositories WHERE id=$1`, id))
}

func (s *Service) DisableRepository(ctx context.Context, actor auth.Principal, id, correlation string) error {
	if err := requireAdmin(actor); err != nil {
		return err
	}
	if !agentlink.IDPattern.MatchString(id) {
		return ErrInvalid
	}
	return pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		if err := activeAdmin(ctx, tx, actor); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `UPDATE heemalscan.git_repositories
			SET disabled_at=clock_timestamp(),updated_at=clock_timestamp()
			WHERE id=$1 AND disabled_at IS NULL`, id)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			var exists bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM heemalscan.git_repositories WHERE id=$1)`, id).Scan(&exists); err != nil {
				return err
			}
			if exists {
				return ErrConflict
			}
			return ErrNotFound
		}
		_, err = tx.Exec(ctx, `INSERT INTO heemalscan.audit_events(correlation_id,actor_id,action,object_type,object_id,outcome)
			VALUES($1,$2,'git.repository.disabled','git_repository',$3,'success')`,
			correlation, actor.UserID, id)
		return err
	})
}

func (s *Service) GetAllowlist(ctx context.Context, actor auth.Principal, agentID string) (AgentAllowlist, error) {
	if err := requireAdmin(actor); err != nil {
		return AgentAllowlist{}, err
	}
	if !agentlink.IDPattern.MatchString(agentID) {
		return AgentAllowlist{}, ErrInvalid
	}
	var exists string
	err := s.db.QueryRow(ctx, `SELECT id::text FROM heemalscan.agents
		WHERE id=$1 AND revoked_at IS NULL`, agentID).Scan(&exists)
	if errors.Is(err, pgx.ErrNoRows) {
		return AgentAllowlist{}, ErrNotFound
	}
	if err != nil {
		return AgentAllowlist{}, err
	}
	rows, err := s.db.Query(ctx, `SELECT host FROM heemalscan.git_agent_allowed_hosts
		WHERE agent_id=$1 ORDER BY host`, agentID)
	if err != nil {
		return AgentAllowlist{}, err
	}
	defer rows.Close()
	result := AgentAllowlist{AgentID: agentID, Hosts: []string{}}
	for rows.Next() {
		var host string
		if err := rows.Scan(&host); err != nil {
			return AgentAllowlist{}, err
		}
		result.Hosts = append(result.Hosts, host)
	}
	return result, rows.Err()
}

func (s *Service) SetAllowlist(ctx context.Context, actor auth.Principal, agentID string, request UpdateAllowlistRequest, correlation string) (AgentAllowlist, error) {
	if err := requireAdmin(actor); err != nil {
		return AgentAllowlist{}, err
	}
	if !agentlink.IDPattern.MatchString(agentID) || len(request.Hosts) > maxAllowlistHosts {
		return AgentAllowlist{}, ErrInvalid
	}
	seen := make(map[string]struct{}, len(request.Hosts))
	hosts := make([]string, 0, len(request.Hosts))
	for _, raw := range request.Hosts {
		host, ok := NormalizeAllowlistHost(raw)
		if !ok {
			return AgentAllowlist{}, ErrInvalid
		}
		if _, duplicate := seen[host]; duplicate {
			continue
		}
		seen[host] = struct{}{}
		hosts = append(hosts, host)
	}
	var result AgentAllowlist
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		if err := activeAdmin(ctx, tx, actor); err != nil {
			return err
		}
		var exists string
		err := tx.QueryRow(ctx, `SELECT id::text FROM heemalscan.agents
			WHERE id=$1 AND revoked_at IS NULL FOR SHARE`, agentID).Scan(&exists)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM heemalscan.git_agent_allowed_hosts WHERE agent_id=$1`, agentID); err != nil {
			return err
		}
		for _, host := range hosts {
			if _, err := tx.Exec(ctx, `INSERT INTO heemalscan.git_agent_allowed_hosts(agent_id,host,created_by)
				VALUES($1,$2,$3)`, agentID, host, actor.UserID); err != nil {
				return err
			}
		}
		_, err = tx.Exec(ctx, `INSERT INTO heemalscan.audit_events(correlation_id,actor_id,action,object_type,object_id,outcome,redacted_details)
			VALUES($1,$2,'git.allowlist.updated','agent',$3,'success',jsonb_build_object('count',$4::integer))`,
			correlation, actor.UserID, agentID, len(hosts))
		if err != nil {
			return err
		}
		result = AgentAllowlist{AgentID: agentID, Hosts: hosts}
		return nil
	})
	return result, err
}
