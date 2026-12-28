package uploads

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"time"

	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/herayafpm/heemalscan/internal/auth"
	"github.com/herayafpm/heemalscan/internal/filepipe"
	"github.com/jackc/pgx/v5"
)

const uploadRecord = `u.id::text,u.target_id::text,u.filename,u.size_bytes,encode(u.sha256,'hex'),j.status,
	COALESCE(j.error_code,''),u.created_at,u.expires_at,u.result`

const ownerQuery = ` FROM heemalscan.dashboard_uploads u JOIN heemalscan.jobs j ON j.id=u.job_id
	JOIN heemalscan.users own ON own.id=u.owner_id AND own.disabled_at IS NULL
	WHERE u.owner_id=$1 AND own.role_code IN ('admin','operator') AND u.expires_at>clock_timestamp()`

type scanner interface{ Scan(...any) error }

func read(row scanner) (Record, error) {
	var upload Record
	var result []byte
	err := row.Scan(&upload.ID, &upload.TargetID, &upload.Filename, &upload.Size, &upload.SHA256, &upload.Status,
		&upload.ErrorCode, &upload.CreatedAt, &upload.ExpiresAt, &result)
	if errors.Is(err, pgx.ErrNoRows) {
		return Record{}, ErrNotFound
	}
	if err != nil {
		return Record{}, err
	}
	if len(result) != 0 {
		if err := json.Unmarshal(result, &upload.Result); err != nil {
			return Record{}, err
		}
	}
	return upload, nil
}

func (s *Service) Get(ctx context.Context, actor auth.Principal, id string) (Record, error) {
	if !CanUpload(actor) {
		return Record{}, ErrForbidden
	}
	if !agentlink.IDPattern.MatchString(id) {
		return Record{}, ErrInvalid
	}
	return read(s.db.QueryRow(ctx, `SELECT `+uploadRecord+ownerQuery+` AND u.id=$2`, actor.UserID, id))
}

func (s *Service) List(ctx context.Context, actor auth.Principal, cursor string) (Page, error) {
	if !CanUpload(actor) {
		return Page{}, ErrForbidden
	}
	var before, beforeID any
	if cursor != "" {
		if len(cursor) > 140 {
			return Page{}, ErrInvalid
		}
		decoded, err := base64.RawURLEncoding.Strict().DecodeString(cursor)
		stamp, id, split := strings.Cut(string(decoded), "|")
		moment, parseErr := time.Parse(time.RFC3339Nano, stamp)
		if err != nil || parseErr != nil || !split || !agentlink.IDPattern.MatchString(id) {
			return Page{}, ErrInvalid
		}
		before, beforeID = moment, id
	}
	page := Page{Items: []Record{}, MaxFileBytes: s.MaxBytes(), QuotaBytes: int64(s.options.QuotaMiB) * filepipe.MiB}
	if err := s.db.QueryRow(ctx, `SELECT COALESCE(sum(bytes_reserved),0)::bigint FROM heemalscan.dashboard_uploads`).Scan(&page.UsedBytes); err != nil {
		return Page{}, err
	}
	low, high := 80, 95
	if s.options.QuotaWarnings != nil {
		if nextLow, nextHigh, err := s.options.QuotaWarnings(ctx); err == nil && nextLow >= 1 && nextHigh <= 99 && nextLow < nextHigh {
			low, high = nextLow, nextHigh
		}
	}
	page.QuotaWarning = quotaWarning(page.UsedBytes, page.QuotaBytes, low, high)
	rows, err := s.db.Query(ctx, `SELECT `+uploadRecord+ownerQuery+`
		AND ($2::timestamptz IS NULL OR (u.created_at,u.id)<($2,$3::uuid))
		ORDER BY u.created_at DESC,u.id DESC LIMIT 26`, actor.UserID, before, beforeID)
	if err != nil {
		return Page{}, err
	}
	defer rows.Close()
	for rows.Next() {
		item, err := read(rows)
		if err != nil {
			return Page{}, err
		}
		if len(page.Items) == 25 {
			last := page.Items[len(page.Items)-1]
			page.NextCursor = base64.RawURLEncoding.EncodeToString([]byte(last.CreatedAt.UTC().Format(time.RFC3339Nano) + "|" + last.ID))
			break
		}
		page.Items = append(page.Items, item)
	}
	return page, rows.Err()
}

func (s *Service) Open(ctx context.Context, actor auth.Principal, id string) (Record, *os.File, error) {
	item, err := s.Get(ctx, actor, id)
	if err != nil {
		return Record{}, nil, err
	}
	file, err := s.storage.open(item.ID, item.Size)
	return item, file, err
}

type Preview struct {
	Text      string `json:"text"`
	Truncated bool   `json:"truncated"`
}

func (s *Service) Preview(ctx context.Context, actor auth.Principal, id string) (Preview, error) {
	item, file, err := s.Open(ctx, actor, id)
	if err != nil {
		return Preview{}, err
	}
	defer file.Close()
	if item.Result == nil || item.Result.SHA256 != item.SHA256 ||
		!(strings.HasPrefix(item.Result.Type, "text/") || item.Result.Type == "application/json" || item.Result.Type == "application/xml") {
		return Preview{}, ErrPreview
	}
	const maxPreview = 4096
	text, err := io.ReadAll(io.LimitReader(file, maxPreview))
	if err != nil {
		return Preview{}, ErrStorage
	}
	return Preview{Text: strings.ToValidUTF8(string(text), "�"), Truncated: item.Size > maxPreview}, nil
}
