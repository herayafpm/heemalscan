package notify

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"time"

	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/herayafpm/heemalscan/internal/auth"
	"github.com/jackc/pgx/v5"
)

// Delivery adalah status satu pengiriman tanpa isi payload.
type Delivery struct {
	ID            string     `json:"id"`
	ChannelID     string     `json:"channel_id"`
	Event         string     `json:"event"`
	Severity      string     `json:"severity"`
	Status        string     `json:"status"`
	Attempts      int        `json:"attempts"`
	LastError     string     `json:"last_error,omitempty"`
	CreatedAt     time.Time  `json:"created_at"`
	NextAttemptAt time.Time  `json:"next_attempt_at"`
	SentAt        *time.Time `json:"sent_at,omitempty"`
}

const channelColumns = `id::text,kind,name,enabled,events,min_severity,include_paths,settings,version,created_at,updated_at`

func scanChannel(row pgx.Row) (Channel, error) {
	var c Channel
	var settings []byte
	err := row.Scan(&c.ID, &c.Kind, &c.Name, &c.Enabled, &c.Events, &c.MinSeverity, &c.IncludePaths, &settings,
		&c.Version, &c.CreatedAt, &c.UpdatedAt)
	if err == nil {
		err = json.Unmarshal(settings, &c.Settings)
	}
	return c, err
}

func administrator(ctx context.Context, tx pgx.Tx, actor auth.Principal) error {
	if actor.Role != auth.Admin {
		return ErrForbidden
	}
	var id string
	err := tx.QueryRow(ctx, `SELECT id::text FROM heemalscan.users WHERE id=$1
		AND role_code='admin' AND disabled_at IS NULL FOR SHARE`, actor.UserID).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrForbidden
	}
	return err
}

func audit(ctx context.Context, tx pgx.Tx, actor, correlation, id, action, kind string) error {
	details, err := json.Marshal(map[string]string{"kind": kind})
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO heemalscan.audit_events
		(correlation_id,actor_id,action,object_type,object_id,outcome,redacted_details,created_at)
		VALUES ($1,$2,$3,'notification_channel',$4,'success',$5,clock_timestamp())`, correlation, actor, action, id, details)
	return err
}

// List mengembalikan saluran dan 50 pengiriman terbaru untuk admin.
func (s *Service) List(ctx context.Context, actor auth.Principal) ([]Channel, []Delivery, error) {
	channels, deliveries := []Channel{}, []Delivery{}
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		if err := administrator(ctx, tx, actor); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT `+channelColumns+` FROM heemalscan.notification_channels ORDER BY created_at,id`)
		if err != nil {
			return err
		}
		for rows.Next() {
			c, err := scanChannel(rows)
			if err != nil {
				rows.Close()
				return err
			}
			channels = append(channels, c)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		rows, err = tx.Query(ctx, `SELECT id::text,channel_id::text,event,severity,status,attempts,last_error,
			created_at,next_attempt_at,sent_at FROM heemalscan.notification_deliveries ORDER BY created_at DESC,id DESC LIMIT 50`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var d Delivery
			if err := rows.Scan(&d.ID, &d.ChannelID, &d.Event, &d.Severity, &d.Status, &d.Attempts, &d.LastError,
				&d.CreatedAt, &d.NextAttemptAt, &d.SentAt); err != nil {
				return err
			}
			deliveries = append(deliveries, d)
		}
		return rows.Err()
	})
	return channels, deliveries, err
}

func newWebhookSecret() string {
	var raw [32]byte
	rand.Read(raw[:])
	return base64.RawURLEncoding.EncodeToString(raw[:])
}

// Create menyimpan saluran baru. Untuk webhook, kunci HMAC dibuat server dan hanya dikembalikan sekali.
func (s *Service) Create(ctx context.Context, actor auth.Principal, correlation string, in Input) (Channel, string, error) {
	if err := in.normalize(); err != nil {
		return Channel{}, "", err
	}
	secret := in.Password
	if in.Kind == "webhook" {
		secret = newWebhookSecret()
	}
	settings, err := json.Marshal(in.Settings)
	if err != nil {
		return Channel{}, "", err
	}
	var channel Channel
	err = pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		if err := administrator(ctx, tx, actor); err != nil {
			return err
		}
		var id string
		if err := tx.QueryRow(ctx, `SELECT gen_random_uuid()::text`).Scan(&id); err != nil {
			return err
		}
		channel, err = scanChannel(tx.QueryRow(ctx, `INSERT INTO heemalscan.notification_channels
			(id,kind,name,enabled,events,min_severity,include_paths,settings,secret,created_by)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) RETURNING `+channelColumns,
			id, in.Kind, in.Name, in.Enabled, in.Events, in.MinSeverity, in.IncludePaths, settings,
			s.seal([]byte(secret), id), actor.UserID))
		if err != nil {
			return err
		}
		return audit(ctx, tx, actor.UserID, correlation, id, "notification.channel_created", in.Kind)
	})
	if err != nil {
		return Channel{}, "", err
	}
	if in.Kind != "webhook" {
		secret = ""
	}
	return channel, secret, nil
}

// Update mengubah saluran dengan pemeriksaan versi. Kata sandi SMTP kosong mempertahankan nilai lama.
func (s *Service) Update(ctx context.Context, actor auth.Principal, correlation, id string, in Input) (Channel, error) {
	if !agentlink.IDPattern.MatchString(id) || in.ExpectedVersion < 1 {
		return Channel{}, ErrInvalid
	}
	keepPassword := in.Kind == "email" && in.Password == ""
	if err := in.normalize(); err != nil {
		return Channel{}, err
	}
	settings, err := json.Marshal(in.Settings)
	if err != nil {
		return Channel{}, err
	}
	var channel Channel
	err = pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		if err := administrator(ctx, tx, actor); err != nil {
			return err
		}
		var kind string
		var version int
		err := tx.QueryRow(ctx, `SELECT kind,version FROM heemalscan.notification_channels WHERE id=$1 FOR UPDATE`, id).Scan(&kind, &version)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if kind != in.Kind {
			return ErrInvalid
		}
		if version != in.ExpectedVersion {
			return ErrConflict
		}
		var secret []byte
		if in.Kind == "email" && !keepPassword {
			secret = s.seal([]byte(in.Password), id)
		}
		channel, err = scanChannel(tx.QueryRow(ctx, `UPDATE heemalscan.notification_channels SET name=$2,enabled=$3,events=$4,
			min_severity=$5,include_paths=$6,settings=$7,secret=COALESCE($8,secret),version=version+1,updated_at=clock_timestamp()
			WHERE id=$1 RETURNING `+channelColumns, id, in.Name, in.Enabled, in.Events, in.MinSeverity, in.IncludePaths, settings, secret))
		if err != nil {
			return err
		}
		return audit(ctx, tx, actor.UserID, correlation, id, "notification.channel_updated", in.Kind)
	})
	return channel, err
}

// Delete menghapus saluran beserta riwayat pengirimannya.
func (s *Service) Delete(ctx context.Context, actor auth.Principal, correlation, id string, expected int) error {
	if !agentlink.IDPattern.MatchString(id) || expected < 1 {
		return ErrInvalid
	}
	return pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		if err := administrator(ctx, tx, actor); err != nil {
			return err
		}
		var kind string
		err := tx.QueryRow(ctx, `DELETE FROM heemalscan.notification_channels WHERE id=$1 AND version=$2 RETURNING kind`, id, expected).Scan(&kind)
		if errors.Is(err, pgx.ErrNoRows) {
			var exists bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM heemalscan.notification_channels WHERE id=$1)`, id).Scan(&exists); err != nil {
				return err
			}
			if exists {
				return ErrConflict
			}
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		return audit(ctx, tx, actor.UserID, correlation, id, "notification.channel_deleted", kind)
	})
}

// RotateSecret membuat kunci HMAC webhook baru dan mengembalikannya sekali.
func (s *Service) RotateSecret(ctx context.Context, actor auth.Principal, correlation, id string, expected int) (Channel, string, error) {
	if !agentlink.IDPattern.MatchString(id) || expected < 1 {
		return Channel{}, "", ErrInvalid
	}
	secret := newWebhookSecret()
	var channel Channel
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		if err := administrator(ctx, tx, actor); err != nil {
			return err
		}
		var kind string
		var version int
		err := tx.QueryRow(ctx, `SELECT kind,version FROM heemalscan.notification_channels WHERE id=$1 FOR UPDATE`, id).Scan(&kind, &version)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if kind != "webhook" {
			return ErrInvalid
		}
		if version != expected {
			return ErrConflict
		}
		channel, err = scanChannel(tx.QueryRow(ctx, `UPDATE heemalscan.notification_channels SET secret=$2,version=version+1,
			updated_at=clock_timestamp() WHERE id=$1 RETURNING `+channelColumns, id, s.seal([]byte(secret), id)))
		if err != nil {
			return err
		}
		return audit(ctx, tx, actor.UserID, correlation, id, "notification.secret_rotated", kind)
	})
	if err != nil {
		return Channel{}, "", err
	}
	return channel, secret, nil
}
