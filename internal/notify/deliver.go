package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/http"
	"net/smtp"
	"net/textproto"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	_ "time/tzdata"

	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/herayafpm/heemalscan/internal/auth"
	"github.com/herayafpm/heemalscan/internal/buildinfo"
	"github.com/jackc/pgx/v5"
)

// sendError membawa kode singkat tanpa rahasia untuk disimpan di riwayat pengiriman.
type sendError struct {
	code      string
	permanent bool
}

func (e sendError) Error() string { return e.code }

var errBlocked = errors.New("alamat tujuan diblokir")

var backoff = []time.Duration{time.Minute, 5 * time.Minute, 15 * time.Minute, time.Hour, 3 * time.Hour, 6 * time.Hour, 12 * time.Hour}

type message struct {
	ID       string
	Event    string
	Severity string
	Payload  map[string]any
}

type target struct {
	ID       string
	Kind     string
	Settings Settings
	Secret   []byte
}

func (s *Service) dialer() *net.Dialer {
	return &net.Dialer{Timeout: 10 * time.Second, Control: func(_, address string, _ syscall.RawConn) error {
		host, _, err := net.SplitHostPort(address)
		if err != nil || blockedAddress(net.ParseIP(host)) {
			return errBlocked
		}
		return nil
	}}
}

func (s *Service) tlsConfig(server string) *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS12, ServerName: server, RootCAs: s.options.RootCAs}
}

func classify(err error) sendError {
	var send sendError
	var netErr net.Error
	var certErr *tls.CertificateVerificationError
	var unknown x509.UnknownAuthorityError
	switch {
	case errors.As(err, &send):
		return send
	case errors.Is(err, errBlocked):
		return sendError{"blocked_address", true}
	case errors.As(err, &certErr), errors.As(err, &unknown):
		return sendError{"tls", false}
	case errors.As(err, &netErr) && netErr.Timeout():
		return sendError{"timeout", false}
	default:
		return sendError{"network", false}
	}
}

// body menyusun payload akhir: metadata pengiriman, tautan dashboard bila tersedia, tanpa link_path.
func body(m message, settings Settings) map[string]any {
	out := map[string]any{"schema_version": 1, "id": m.ID, "event": m.Event, "severity": m.Severity}
	for key, value := range m.Payload {
		if key != "link_path" {
			out[key] = value
		}
	}
	if path, ok := m.Payload["link_path"].(string); ok && settings.LinkBase != "" {
		out["link"] = strings.TrimSuffix(settings.LinkBase, "/") + path
	}
	return out
}

// Signature menghasilkan nilai header X-HeemalScan-Signature yang dapat dihitung ulang penerima
// untuk memverifikasi webhook: HMAC-SHA256 dengan kunci saluran atas `timestamp.body`.
func Signature(secret []byte, timestamp string, body []byte) string {
	return sign(secret, timestamp, body)
}

// sign menghasilkan tanda tangan HMAC-SHA256 atas `timestamp.body`.
func sign(secret []byte, timestamp string, payload []byte) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(timestamp + "."))
	mac.Write(payload)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

func (s *Service) sendWebhook(ctx context.Context, t target, m message) error {
	payload, err := json.Marshal(body(m, t.Settings))
	if err != nil {
		return sendError{"payload", true}
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, t.Settings.URL, bytes.NewReader(payload))
	if err != nil {
		return sendError{"invalid_url", true}
	}
	timestamp := strconv.FormatInt(s.options.Now().Unix(), 10)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("User-Agent", "HeemalScan/"+buildinfo.Current().Version)
	request.Header.Set("X-HeemalScan-Event", m.Event)
	request.Header.Set("X-HeemalScan-Delivery", m.ID)
	request.Header.Set("X-HeemalScan-Timestamp", timestamp)
	request.Header.Set("X-HeemalScan-Signature", sign(t.Secret, timestamp, payload))
	client := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{DialContext: s.dialer().DialContext, TLSClientConfig: s.tlsConfig(""),
			TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 10 * time.Second, DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	response, err := client.Do(request)
	if err != nil {
		return classify(err)
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 64*1024))
	if response.StatusCode >= 200 && response.StatusCode < 300 {
		return nil
	}
	retry := response.StatusCode == http.StatusRequestTimeout || response.StatusCode == http.StatusTooManyRequests ||
		response.StatusCode >= 500
	return sendError{fmt.Sprintf("http_%d", response.StatusCode), !retry}
}

var jakarta = func() *time.Location {
	location, err := time.LoadLocation("Asia/Jakarta")
	if err != nil {
		return time.FixedZone("WIB", 7*3600)
	}
	return location
}()

func (s *Service) emailLocation(ctx context.Context) *time.Location {
	if s.options.Timezone != nil {
		if name, err := s.options.Timezone(ctx); err == nil && name != "" {
			if location, err := time.LoadLocation(name); err == nil {
				return location
			}
		}
	}
	return jakarta
}

func plain(value string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, value)
}

// emailMessage menyusun email teks biasa. Nilai header sudah divalidasi tanpa CR/LF; judul yang
// berasal dari nama target dibersihkan dari karakter kontrol.
func emailMessage(m message, settings Settings, now time.Time, location *time.Location) []byte {
	content := body(m, settings)
	title, _ := content["title"].(string)
	var text strings.Builder
	fmt.Fprintf(&text, "%s\n\nTingkat: %s\nPeristiwa: %s\n", plain(title), m.Severity, m.Event)
	if occurred, ok := content["occurred_at"].(string); ok {
		if at, err := time.Parse(time.RFC3339Nano, occurred); err == nil {
			occurred = at.In(location).Format("02 Jan 2006 15.04 MST")
		}
		fmt.Fprintf(&text, "Waktu: %s\n", plain(occurred))
	}
	for _, key := range []string{"target", "agent"} {
		if object, ok := content[key].(map[string]any); ok {
			fmt.Fprintf(&text, "%s: %v\n", map[string]string{"target": "Target", "agent": "Agent"}[key], plain(fmt.Sprint(object["name"])))
		}
	}
	if details, ok := content["details"].(map[string]any); ok {
		keys := make([]string, 0, len(details))
		for key := range details {
			keys = append(keys, key)
		}
		slices.Sort(keys)
		for _, key := range keys {
			fmt.Fprintf(&text, "%s: %s\n", key, plain(fmt.Sprint(details[key])))
		}
	}
	if link, ok := content["link"].(string); ok {
		fmt.Fprintf(&text, "\nBuka dashboard: %s\n", link)
	}
	text.WriteString("\nPesan ini dikirim otomatis oleh HeemalScan.\n")
	var out bytes.Buffer
	header := textproto.MIMEHeader{}
	header.Set("From", settings.From)
	header.Set("To", strings.Join(settings.To, ", "))
	header.Set("Subject", mime.QEncoding.Encode("utf-8", "[HeemalScan] "+plain(title)))
	header.Set("Date", now.Format(time.RFC1123Z))
	header.Set("Message-ID", "<"+m.ID+"@heemalscan.invalid>")
	header.Set("MIME-Version", "1.0")
	header.Set("Content-Type", "text/plain; charset=utf-8")
	header.Set("Content-Transfer-Encoding", "quoted-printable")
	for _, key := range []string{"From", "To", "Subject", "Date", "Message-ID", "MIME-Version", "Content-Type", "Content-Transfer-Encoding"} {
		fmt.Fprintf(&out, "%s: %s\r\n", key, header.Get(key))
	}
	out.WriteString("\r\n")
	writer := quotedprintable.NewWriter(&out)
	_, _ = writer.Write([]byte(strings.ReplaceAll(text.String(), "\n", "\r\n")))
	_ = writer.Close()
	return out.Bytes()
}

func smtpCode(err error) error {
	if err == nil {
		return nil
	}
	var proto *textproto.Error
	if errors.As(err, &proto) {
		if proto.Code == 535 || proto.Code == 534 || proto.Code == 530 {
			return sendError{"smtp_auth", true}
		}
		return sendError{"smtp_" + strconv.Itoa(proto.Code), proto.Code >= 500}
	}
	return classify(err)
}

func (s *Service) sendEmail(ctx context.Context, t target, m message) error {
	settings := t.Settings
	address := net.JoinHostPort(settings.Host, strconv.Itoa(settings.Port))
	conn, err := s.dialer().DialContext(ctx, "tcp", address)
	if err != nil {
		return classify(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	if settings.Security == "tls" {
		secure := tls.Client(conn, s.tlsConfig(settings.Host))
		if err := secure.HandshakeContext(ctx); err != nil {
			return classify(err)
		}
		conn = secure
	}
	client, err := smtp.NewClient(conn, settings.Host)
	if err != nil {
		return smtpCode(err)
	}
	defer client.Close()
	if err := client.Hello("heemalscan.invalid"); err != nil {
		return smtpCode(err)
	}
	if settings.Security == "starttls" {
		if ok, _ := client.Extension("STARTTLS"); !ok {
			return sendError{"starttls_unavailable", true}
		}
		if err := client.StartTLS(s.tlsConfig(settings.Host)); err != nil {
			return classify(err)
		}
	}
	if settings.Username != "" {
		if err := client.Auth(smtp.PlainAuth("", settings.Username, string(t.Secret), settings.Host)); err != nil {
			return smtpCode(err)
		}
	}
	if err := client.Mail(settings.From); err != nil {
		return smtpCode(err)
	}
	for _, to := range settings.To {
		if err := client.Rcpt(to); err != nil {
			return smtpCode(err)
		}
	}
	data, err := client.Data()
	if err != nil {
		return smtpCode(err)
	}
	if _, err := data.Write(emailMessage(m, settings, s.options.Now(), s.emailLocation(ctx))); err != nil {
		return smtpCode(err)
	}
	if err := data.Close(); err != nil {
		return smtpCode(err)
	}
	return smtpCode(client.Quit())
}

func (s *Service) send(ctx context.Context, t target, m message) error {
	switch t.Kind {
	case "webhook":
		return s.sendWebhook(ctx, t, m)
	case "email":
		return s.sendEmail(ctx, t, m)
	default:
		return sendError{"unsupported", true}
	}
}

type due struct {
	message
	target
	attempts int
}

// Dispatch mengirim pengiriman yang jatuh tempo. Klaim memakai lease lima menit agar proses yang
// terhenti tidak menahan pengiriman selamanya.
func (s *Service) Dispatch(ctx context.Context) (int, error) {
	var batch []due
	var broken []string
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT d.id::text,d.event,d.severity,d.payload,d.attempts,c.id::text,c.kind,c.settings,c.secret
			FROM heemalscan.notification_deliveries d JOIN heemalscan.notification_channels c ON c.id=d.channel_id
			WHERE d.status='pending' AND d.next_attempt_at<=clock_timestamp() AND c.enabled
			ORDER BY d.next_attempt_at,d.id LIMIT 20 FOR UPDATE OF d SKIP LOCKED`)
		if err != nil {
			return err
		}
		for rows.Next() {
			var item due
			var payload, settings, sealed []byte
			if err := rows.Scan(&item.message.ID, &item.Event, &item.Severity, &payload, &item.attempts, &item.target.ID,
				&item.Kind, &settings, &sealed); err != nil {
				rows.Close()
				return err
			}
			// Data yang tidak dapat dibaca, misalnya rahasia setelah kunci instalasi diganti, ditandai
			// gagal agar tidak menahan pengiriman lain.
			if json.Unmarshal(payload, &item.Payload) != nil || json.Unmarshal(settings, &item.Settings) != nil {
				broken = append(broken, item.message.ID)
				continue
			}
			if item.Secret, err = s.open(sealed, item.target.ID); err != nil {
				broken = append(broken, item.message.ID)
				continue
			}
			batch = append(batch, item)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for _, item := range batch {
			if _, err := tx.Exec(ctx, `UPDATE heemalscan.notification_deliveries SET next_attempt_at=clock_timestamp()+interval '5 minutes'
				WHERE id=$1`, item.message.ID); err != nil {
				return err
			}
		}
		for _, id := range broken {
			if _, err := tx.Exec(ctx, `UPDATE heemalscan.notification_deliveries SET status='failed',attempts=attempts+1,
				last_error='channel_unreadable' WHERE id=$1`, id); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	for _, item := range batch {
		sendCtx, cancel := context.WithTimeout(ctx, 40*time.Second)
		result := s.send(sendCtx, item.target, item.message)
		cancel()
		clear(item.Secret)
		if err := s.record(ctx, item.message.ID, item.attempts, result); err != nil {
			return len(batch), err
		}
	}
	return len(batch), nil
}

func (s *Service) record(ctx context.Context, id string, attempts int, result error) error {
	if result == nil {
		_, err := s.db.Exec(ctx, `UPDATE heemalscan.notification_deliveries SET status='sent',attempts=attempts+1,last_error='',
			sent_at=clock_timestamp() WHERE id=$1`, id)
		return err
	}
	failure := classify(result)
	attempts++
	if failure.permanent || attempts >= MaxAttempts {
		_, err := s.db.Exec(ctx, `UPDATE heemalscan.notification_deliveries SET status='failed',attempts=$2,last_error=$3
			WHERE id=$1`, id, attempts, failure.code)
		return err
	}
	wait := backoff[min(attempts-1, len(backoff)-1)]
	_, err := s.db.Exec(ctx, `UPDATE heemalscan.notification_deliveries SET attempts=$2,last_error=$3,
		next_attempt_at=clock_timestamp()+make_interval(secs=>$4) WHERE id=$1`, id, attempts, failure.code, wait.Seconds())
	return err
}

// Test mengirim pesan contoh langsung ke saluran tanpa mencatatnya sebagai pengiriman peristiwa.
// Hasil dicatat di audit; kode kegagalan dikembalikan agar admin dapat memperbaiki pengaturan.
func (s *Service) Test(ctx context.Context, actor auth.Principal, correlation, id string) (string, error) {
	if !agentlink.IDPattern.MatchString(id) {
		return "", ErrInvalid
	}
	var t target
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		if err := administrator(ctx, tx, actor); err != nil {
			return err
		}
		var settings, sealed []byte
		err := tx.QueryRow(ctx, `SELECT kind,settings,secret FROM heemalscan.notification_channels WHERE id=$1`, id).Scan(&t.Kind, &settings, &sealed)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if json.Unmarshal(settings, &t.Settings) != nil {
			return ErrInvalid
		}
		t.ID = id
		t.Secret, err = s.open(sealed, id)
		return err
	})
	if err != nil {
		return "", err
	}
	defer clear(t.Secret)
	m := message{ID: correlation, Event: "notification.test", Severity: "medium", Payload: map[string]any{
		"title": "Uji notifikasi HeemalScan", "occurred_at": s.options.Now().UTC().Format(time.RFC3339),
		"link_path": "/notifikasi", "details": map[string]any{"note": "Saluran ini menerima notifikasi dari HeemalScan."}}}
	sendCtx, cancel := context.WithTimeout(ctx, 40*time.Second)
	result := s.send(sendCtx, t, m)
	cancel()
	code, outcome := "", "success"
	if result != nil {
		code, outcome = classify(result).code, "failure"
	}
	details, _ := json.Marshal(map[string]string{"kind": t.Kind, "result": code})
	_, err = s.db.Exec(ctx, `INSERT INTO heemalscan.audit_events
		(correlation_id,actor_id,action,object_type,object_id,outcome,redacted_details,created_at)
		VALUES ($1,$2,'notification.test_sent','notification_channel',$3,$4,$5,clock_timestamp())`,
		correlation, actor.UserID, id, outcome, details)
	return code, err
}

// Run mengumpulkan dan mengirim notifikasi berkala sampai konteks berakhir.
func (s *Service) Run(ctx context.Context, report func(error)) {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		work, cancel := context.WithTimeout(ctx, 2*time.Minute)
		err := s.Collect(work)
		for err == nil {
			var sent int
			sent, err = s.Dispatch(work)
			if sent == 0 {
				break
			}
		}
		cancel()
		if err != nil && ctx.Err() == nil && report != nil {
			report(err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
