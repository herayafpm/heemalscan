# Outbound Notifications

> [Bahasa Indonesia](../NOTIFICATIONS.md) | **English**

The central server can send alerts to an HTTPS webhook or email (SMTP) without an admin having to open the dashboard. Per-user dashboard notifications continue to work as before; outbound notifications are a concise copy for channels selected by the admin.

## Setup

1. Apply migration `0019_outbound_notifications.sql` (and `0024_git_operations.sql` for the `git` event). The central server refuses to start if the migration has not been applied.
2. Sign in as administrator and open **Notifications** (`/notifikasi`).
3. Select **Add channel**, fill in the type, name, events, and minimum severity, then save.
4. For webhooks, copy the signing key that appears once after the channel is created. If lost, select **Create new key**; the old key immediately becomes invalid.
5. Select **Send test** to ensure the address, certificate, and credentials are correct. Test results are recorded in the audit.

Channel secrets (webhook HMAC key and SMTP password) are encrypted with AES-GCM using a key derived from `HEEMALSCAN_AUTH_KEY` and bound to the channel ID. Secrets are never returned by the list API and are not recorded in the audit. If `HEEMALSCAN_AUTH_KEY` is changed, old secrets become unreadable: delivery is marked failed with code `channel_unreadable`, then the admin needs to create a new webhook key or refill the SMTP password.

## Events

| Option | Event | Severity | Source |
| --- | --- | --- | --- |
| Agent finding | `finding.detected` | Highest of the file findings (medium, high, critical) | Agent scan results; one message per file per finding content, so rescanning with the same finding is not resent. |
| Quarantine | `quarantine.contained` | high | Files successfully quarantined by the agent. |
| Late agent | `agent.late` | high | Heartbeat exceeds `agent.stale_after_seconds` (default 300 seconds); one message per disconnected period. |
| Vulnerability | `vulnerability.detected` | Highest in the group | New vulnerabilities are summarized per target per hour. |
| Remediation plan | `remediation.*` | medium or high | Deadline reached/changed, risk acceptance ended or changed, and verification/reopen for vulnerability and Git finding plans. |
| License | `license.expiry.30`, `.7`, `.1` | high or critical | License expiry reminders. |
| Git finding | `finding.detected` | Highest of the Git findings (medium, high, critical) | One message per stable deduplicated Git finding; contains repository name, rule ID, category, last commit, and occurrence count (plus path when **Include file paths** is enabled). |
| Git repository scan | `git.scan_failed` | high | Failed or partial Git repository scans; one message per scan with repository name, status, error code, and ref. |

The channel minimum severity only filters agent findings and vulnerabilities. Events are sent only if they occurred after the channel was created and within the last 24 hours, so enabling a channel does not resend old history.

## Message content and privacy

Messages contain a title, severity, time, target or agent name and ID, and a summary (rule ID, finding count, SHA-256 and quarantine file size). File contents, line evidence, and secret values are never sent. Relative file paths are included only when the **Include file paths** option is enabled. If **Dashboard address** is filled, the message includes a link to the related page.

## Webhook

The central server sends JSON `POST` to an HTTPS URL with TLS 1.2 or newer and a system-trusted certificate. Redirects are not followed. Link-local addresses (for example cloud metadata `169.254.169.254`), multicast, and unspecified addresses are rejected; private and loopback addresses are allowed for internal relays.

| Header | Content |
| --- | --- |
| `X-HeemalScan-Event` | Event name, for example `finding.detected` or `notification.test` |
| `X-HeemalScan-Delivery` | Delivery ID; the same on every retry |
| `X-HeemalScan-Timestamp` | Unix time at delivery |
| `X-HeemalScan-Signature` | `sha256=` followed by the hex-encoded HMAC-SHA256 of `timestamp + "." + body`, using the channel key |

```json
{
  "schema_version": 1,
  "id": "6f1c…",
  "event": "finding.detected",
  "severity": "high",
  "title": "Temuan high pada target web",
  "occurred_at": "2026-12-01T03:04:05Z",
  "target": { "id": "…", "name": "web" },
  "details": { "count": 2, "rules": ["php.dynamic-request", "secret.github-token"] },
  "link": "https://dashboard.example/temuan"
}
```

Recipients should recompute the signature and compare it in constant time, reject timestamps that are too old (for example more than five minutes), and ignore `X-HeemalScan-Delivery` values that have already been processed.

```python
import hashlib, hmac, time

def valid(secret: bytes, headers, body: bytes) -> bool:
    timestamp = headers["X-HeemalScan-Timestamp"]
    if abs(time.time() - int(timestamp)) > 300:
        return False
    expected = "sha256=" + hmac.new(secret, timestamp.encode() + b"." + body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, headers["X-HeemalScan-Signature"])
```

2xx responses are considered delivered. Responses 408, 429, 5xx, network errors, timeouts, and TLS errors are retried. Other 4xx responses and blocked addresses fail immediately.

## Email

Fill in the SMTP server, port, security (`starttls` for port 587 or `tls` for port 465), username, password, sender address, and up to ten recipients. The central server requires TLS: servers that do not offer STARTTLS are rejected with code `starttls_unavailable`, and PLAIN authentication is sent only after TLS is active. Messages are UTF-8 plain text with times following the global `ui.timezone` setting (default Asia/Jakarta). When editing an email channel, leave the password empty to keep the old value.

SMTP failure codes: `smtp_auth` for rejected credentials (reply 530, 534, or 535), `starttls_unavailable` for servers without STARTTLS, and `smtp_` followed by the server reply code for other rejections, for example `smtp_550` (permanent) or `smtp_451` (temporary, retried).

## Failure codes

The **Notifications** page displays the meaning of the following codes in delivery history and **Send test** results.

| Code | Meaning | Retried |
| --- | --- | --- |
| `http_NNN` | Webhook recipient replies with HTTP status `NNN` | Only 408, 429, and 5xx |
| `network` | Cannot connect to the destination server | Yes |
| `timeout` | Destination server does not respond | Yes |
| `tls` | Server certificate is not trusted | Yes |
| `blocked_address` | Destination address is link-local, multicast, or unspecified | No |
| `invalid_url` | Webhook URL is invalid | No |
| `smtp_auth`, `starttls_unavailable`, `smtp_NNN` | See the Email section | `smtp_4xx` only |
| `channel_unreadable` | Channel secret is unreadable after `HEEMALSCAN_AUTH_KEY` changes | No |

## Delivery and retries

The central server collects events and sends the queue every 15 seconds. Retries are spaced 1 minute, 5 minutes, 15 minutes, 1 hour, 3 hours, 6 hours, then 12 hours; after eight attempts the delivery is marked failed. The **Notifications** page shows the 50 latest deliveries along with attempt counts and failure codes. Deleting a channel also deletes its delivery history. Disabled channels do not collect or send new events.
