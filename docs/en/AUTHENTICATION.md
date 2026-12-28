# HeemalScan Accounts and Authentication

> [Bahasa Indonesia](../AUTHENTICATION.md) | **English**

## Setting up the first admin account

Apply all migrations with `npm run db:migrate`. Set `HEEMALSCAN_DATABASE_URL` on the server and CLI processes. Use a PostgreSQL URL that points to the same database as the migrations. Hosts other than loopback IP require `sslmode=verify-full`.

Create `HEEMALSCAN_AUTH_KEY` once with `go run ./cmd/server --generate-auth-key` or the same flag on the binary. Store that Base64 value in the installation's secret storage and put it into the server and CLI environment. Reuse the same key on restart and restore because the key protects the stored authenticator seed.

Prepare a trusted HTTPS certificate that matches the dashboard address. The server at this stage listens on the loopback IP. With the environment filled in, run:

```sh
go run ./cmd/server --issue-bootstrap
go run ./cmd/server --tls-cert /path/to/dashboard.crt --tls-key /path/to/dashboard.key
```

The first command outputs JSON containing a one-time token valid for 15 minutes. Treat the token as a credential. Reissuing replaces the previous bootstrap token. Open `/siapkan` at the HTTPS address printed by the server, enter the token, add the TOTP key to an authenticator app, then confirm the code to create the account. Save the eight recovery codes shown. Sign in through `/masuk` using the password and one of the MFA methods.

Accounts use a name of 3–64 ASCII characters. New passwords require at least 12 characters. TOTP uses SHA-1, six digits, and a 30-second step. Codes from an already-used time step are rejected. After setup, wait for the next code before signing in with the authenticator or use a recovery code.

## Sessions and permissions

Password verification creates an MFA challenge for five minutes. Successful MFA verification creates an eight-hour session via a `Secure`, `HttpOnly`, `SameSite=Strict` cookie. Signing out revokes the session from PostgreSQL. Account mutations check the same origin and, after login, the `X-CSRF-Token` header. Sessions reference the account's current status and role.

Admins can issue additional account tokens through `POST /api/v1/auth/invitations`. The token binds the account name and role and is valid for 15 minutes. Hand the token privately to the account owner for use at `/siapkan`. The API returns the token in the first response.

Admins manage global access. Operators require the appropriate permissions on the target, including separate permissions for restore, whitelist, and quarantine deletion. Viewers can only receive `read`. Admins replace the grant list through `PUT /api/v1/auth/users/{id}/targets/{targetId}/grants` with a `capabilities` object. An empty list revokes all of the account's permissions on the target. `GET /api/v1/targets` and `GET /api/v1/targets/{id}` enforce those restrictions. The full contract is available in [OpenAPI](../../api/openapi.json).

## Storage and testing

Argon2id uses a random salt per account. PostgreSQL stores hashes of session tokens, challenges, setup tokens, and recovery codes. The TOTP seed is stored with AES-GCM plus the installation key. Challenges limit MFA to six attempts and per-IP and account-name rate limiters are stored in the database. Credentials, cookies, security codes, and request bodies are not logged by handlers.

`bash scripts/test-auth.sh` uses a test PostgreSQL with permission to create databases. The script creates a temporary database, runs migrations, tests the API over HTTPS, then drops the fixture database. Run from the project root with `PGHOST`, `PGDATABASE`, `PGUSER`, and fixture credentials according to the environment.

Algorithm references are available at [Go Argon2id](https://pkg.go.dev/golang.org/x/crypto/argon2) and [RFC 6238](https://www.rfc-editor.org/rfc/rfc6238).
