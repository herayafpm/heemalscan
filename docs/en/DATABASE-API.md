# PostgreSQL Migrations and API Contract

> [Bahasa Indonesia](../DATABASE-API.md) | **English**

## Initial migration

Use PostgreSQL 15 or newer because the schema sets foreign key columns to NULL when job history is deleted. PostgreSQL 16 is used in migration testing. Prepare the application database and use a migration account that is authorized to create schemas. The connection follows libpq settings, including TLS policy and local credentials.

Example usage on Linux from the project root:

```sh
PGHOST=127.0.0.1 PGPORT=5432 PGUSER=heemalscan_migrator PGDATABASE=heemalscan npm run db:migrate
```

The migration stores tables in the `heemalscan` schema. The runner takes an advisory lock within a database transaction, verifies the checksums of already-applied migrations, then runs pending migrations. Running the command again on the same schema only verifies the history. Applied migration files are immutable. Further changes use the next numbered file. Use a backup to return from an incompatible migration.

`bash scripts/test-migrations.sh` requires Node.js and a PostgreSQL client at least the same major version as the server. The command creates two temporary databases on the test server selected through `PGHOST` and `PGDATABASE`. The test account must be able to create databases. The script tests migrations, constraints, backup and restore, and rejection of a differing checksum on a restore copy.

## HTTP contract

[OpenAPI](../../api/openapi.json) is the source of client types. `npm run api:generate` updates the TypeScript types. `npm run api:check` checks that the generated result matches the contract. The `x-implementation` field indicates service status. Central status, health check, [authentication](AUTHENTICATION.md), and permission-checked target reads are available. Account and target endpoints are active after PostgreSQL and HTTPS are configured.

Dashboard endpoints use a session cookie and a CSRF token for mutations. Agent endpoints use mTLS after enrollment; enrollment uses a one-time token and TLS with server verification. Target scope and capabilities are checked by the backend before reads or changes. The next cursor is opaque and bound to the caller's filters and scope.

The agent sends per-file metadata to `POST /agent/v1/targets/{id}/observations`. The central server accepts reports for active targets assigned to that agent. Reports with an observation time equal to or earlier than the stored result do not replace it. `GET /api/v1/findings` requires a session and target read permission. Optional health metrics on the heartbeat are available to administrators through `GET /api/v1/agents`.

Component snapshots are sent through `POST /agent/v1/targets/{id}/inventory` for active targets on a version approved by the agent. Resending with the same ID and payload is idempotent. `GET /api/v1/targets/{id}/inventory` requires target read permission and uses the same snapshot ID when loading the next page.

JSON errors carry `code`, `message`, `correlation_id`, and `retryable`. Foundation handlers also return the same ID through the `X-Correlation-ID` header.

## Idempotency

For operations that accept `Idempotency-Key`, use a new key for each user action and send the same key when repeating the request. Store records by caller identity, operation, and key hash. The request fingerprint covers path parameters and the validated body with canonical serialization. The same key with a different fingerprint yields 409. A matching request retrieves the stored status and response.

Mutation handlers will bind data changes, job IDs, and idempotency records in the same transaction. Key races are resolved by a unique constraint and reading the record after the winning transaction commits. Responses containing credentials, activation codes, or raw tokens are outside this replay storage. Authorization needs to be checked on every retry. The initial record TTL is 24 hours from commit.

The central server stores agent event acknowledgements by agent ID and event ID. The central server sends the acknowledgement only after commit. Events with the same ID and a different payload must be rejected as a conflict. Operational mutations along with those replay rules are enabled as their respective handlers become available.

## Advisory data updates

Apply all migrations up to `0031_advisory_ecosystems.sql` before running the central server of this version. Enable `--advisory-online` in the central server configuration or set `HEEMALSCAN_ADVISORY_ONLINE=true` in the `.deb` package configuration to schedule HTTPS downloads of the OSV Packagist, PyPI, npm, and Go dumps as well as the Ubuntu 26.04 image OVAL feed from Canonical. Offline installations can import signed packages. [OSV dumps per ecosystem](https://google.github.io/osv.dev/data/#per-ecosystem-downloads) · [Canonical OVAL feed](https://security-metadata.canonical.com/oval/)

Administrators can set the check interval and staleness threshold through global settings. The defaults are one hour with jitter and a 24-hour threshold since the last successful check. The central server records the ETag after a successful promotion and performs per-source backoff while respecting `Retry-After`. The **Advisories** page shows upstream data time, the last check, failures, and the active dataset. Requests to feed providers do not include target inventory or identity. URLs from advisory content are not followed.

The central server stages the entire dump and switches the dataset pointer in one transaction after validation succeeds. Changed records produce a new revision. Explicit withdrawals are retained in the `withdrawn_at` column. IDs missing from a per-ecosystem dump do not appear in that source's active dataset and remain findable in stored older snapshots. Valid aliases are stored with the revision without merging packages across ecosystems. OSV repository qualifiers are still stored. For subsequent matching, `heemalscan.active_advisory_revisions` contains active dataset membership along with withdrawal status. [OSV schema](https://ossf.github.io/osv-schema/)

Packagist, PyPI, and Go are limited to 64 MiB compressed and 60,000 records each. The npm limit is 320 MiB compressed and 350,000 records. For OSV sources, additional limits are 640 MiB decompressed and 4 MiB per record. The Ubuntu OVAL feed is limited to 8 MiB compressed and 64 MiB decompressed. The last five versions are retained for rollback, along with an older version that is currently active if selected again. Rollback pauses source updates until an administrator selects **Resume updates**. Offline imports and rollbacks are recorded in the audit.

### Signed offline packages

Prepare an Ed25519 key pair on the issuer machine. The central server receives the public key PEM through `--advisory-public-key /path/advisory-public.pem`. Store the private key on the issuer machine. The accepted private format is PKCS#8 PEM.

```sh
umask 077
openssl genpkey -algorithm ED25519 -out advisory-private.pem
openssl pkey -in advisory-private.pem -pubout -out advisory-public.pem
heemalscan-advisory pack \
  --source osv-packagist --archive packagist.zip --private-key advisory-private.pem \
  --serial "$ADVISORY_SERIAL" --data-at "$ADVISORY_DATA_UTC" --out packagist.hsadv
```

Use `osv-pypi` for the PyPI dump, `osv-npm` for the npm dump, `osv-go` for the Go dump, and `ubuntu-2604-oci` for `oci.com.ubuntu.resolute.usn.oval.xml.bz2`. For Ubuntu, use the `.xml.bz2` file directly as `--archive`. Fill in the data time from the upstream snapshot time in RFC3339 and increment the serial number for each new issuance per source. Import `.hsadv` through **Advisories → Offline package**. The central server verifies the manifest signature, hash, size, archive structure, and serial number before promotion. The same package can be sent again without re-enabling a rolled-back version.

The runtime fetches data from OSV and HeemalScan builds do not include advisory dumps. Licenses follow the producer of the records. OSV lists the GitHub Advisory Database and PyPI Advisory Database as CC BY 4.0 and the Drupal Advisory Database as MIT. Before distributing data packages to customers, record attribution and check the licenses of all records from included sources. The package signature proves the package issuer trusted by the installation. [OSV source attribution and licenses](https://google.github.io/osv.dev/data/#current-data-sources)

## Per-target matching results

`GET /api/v1/targets/{id}/vulnerabilities` requires an HTTPS session and target read permission. The response separates matching status `waiting_inventory`, `pending`, or `current`, feed coverage, advisory matches, and runtime support schedule. To continue pages, send `check` from `check_id` and `offset` from `next_offset`. HTTP 409 means the result has been replaced and the caller needs to read the first page again. [OpenAPI contract](../../api/openapi.json)

## Remediation plan API

Create a plan through `POST /api/v1/remediation-plans` with a finding ID and `Idempotency-Key`. View plans, recipient notifications, and guidance through `GET /api/v1/targets/{id}/remediation-plans`. The `finding` parameter selects a finding and `cursor` fetches the next page. Change a plan through `PUT /api/v1/targets/{id}/remediation-plans/{finding}` with the last-read version. HTTP 409 indicates the plan version has changed.

All operations use an HTTPS session. Changes require CSRF and target read and triage permission. Recipients can mark a private notification as read through `POST /api/v1/targets/{id}/remediation-notifications/{notice}/read`. Only inventory-based verification results set the `verified_fixed` status. [OpenAPI contract](../../api/openapi.json)

## Git, findings, and central cache

Git migrations cover `0022_git_repositories.sql` through `0033_additional_ecosystems.sql`. Key tables: `git_credentials`, `git_repositories`, `git_agent_allowed_hosts`, `git_agent_known_hosts`, `git_repository_scans`, `git_scan_findings`, `git_webhook_deliveries`, `git_repository_findings`, `git_finding_occurrences`, `git_remediation_plans`, `git_scan_components`, `git_scan_vulnerabilities`, `git_pr_reports`, `git_repository_grants`, `git_pr_inline_comments`, and `git_blob_cache`.

Migration `0030_git_pr_rbac.sql` adds per-repository PR providers, `git_repository_grants`, and `git_pr_inline_comments`; `0031_advisory_ecosystems.sql` adds NuGet/crates.io/Maven; `0032_rubygems_advisories.sql` adds RubyGems; `0033_additional_ecosystems.sql` adds SwiftURL/Pub/Hex, `git_pr_reports.check_run_id`, and `pull_request_number` in the PR inline comment key. Git admin endpoints: `GET/PUT /api/v1/git/repositories/{id}`, `POST .../test`, `GET .../webhooks`, `POST .../webhooks/{deliveryId}/retry`, `GET .../pr-reports`, `POST .../pr-reports/{scanId}/retry`, `GET /api/v1/git/notifications`, `POST /api/v1/git/notifications/{id}/read`, `GET /api/v1/git/findings`, `POST /api/v1/git/findings/{id}/status`, and `PUT /api/v1/git/findings/{id}/plan`. Agent mTLS endpoints: `/agent/v1/git/scans/claim`, `/agent/v1/git/scans/{id}/result`, `/agent/v1/git/blobs/lookup`, and `/agent/v1/git/blobs/store`.

Git lockfile matching uses the same active advisory datasets as targets and stores `affected`/`unknown` results per scan; `affected` findings enter `git_repository_findings` with category `vulnerability` and JSON details. GitHub PR reporting uses the `git_pr_reports` queue and encrypted token credentials. [OpenAPI contract](../../api/openapi.json)

## Licenses

The [Go entitlement interface](../../internal/licensing/entitlement.go) defines checkpoints for agent enrollment, scanning on authorized targets, quarantine restore, and paid updates. Handlers still check user access rights. Enrollment that passes the license check must reserve a quota slot atomically so concurrent requests do not exceed the license.

### Offline license issuance and verification

The central server exports the fingerprint from the installation's existing PKI. Send the fingerprint to the issuer as the installation identity.

```sh
heemalscan-server --agent-pki-dir "$INSTALLATION_PKI" --license-binding
```

Prepare a private directory on the issuer machine. Use a new key pair for licenses and distribute the public key through a trusted channel together with `key_id`. Keep encrypted backups of the private key and the issuer's SQLite registry. When backing up the registry by copying the file, close the CLI process using it first.

```sh
umask 077
install -d -m 700 "$ISSUER_DIR"
openssl genpkey -algorithm ED25519 -out "$ISSUER_DIR/seller.key"
openssl pkey -in "$ISSUER_DIR/seller.key" -pubout -out "$ISSUER_DIR/seller.pub.pem"
heemalscan-license-issuer issue --registry "$ISSUER_DIR/licenses.sqlite" \
  --private-key "$ISSUER_DIR/seller.key" --key-id seller-1 \
  --customer-id "$CUSTOMER_ID" --binding "$INSTALLATION_BINDING" --plan trial \
  --out "$ISSUER_DIR/trial.hslicense"
```

A trial is valid for up to 30 days with a maximum of three agents. The built-in trial option uses both limits. For `subscription`, use `--max-agents`, `--expires-at`, and `--updates-until`. For `perpetual`, use `--max-agents` and `--updates-until`. Add `--feature` for each feature code. Perpetual status remains active as long as its license term is valid. `updates_until` limits the allowed update package release date for licensed features, including reinstalling an older release that is still covered.

- `renew` issues a new revision with the same binding. Include `--license-id` and `--expect-revision`. A trial can be converted to a paid plan through `--plan`.
- `transfer` preserves the quota, features, and applicable end date. Include the ID and revision, the destination installation fingerprint through `--binding`, and new paths for `--out` and `--revocation-out`.
- `revoke` creates a signed revocation file through `--revocation-out` for the revoked binding and revision.
- `history` shows history per ID. `export` re-emits a file by ID; use the `--revision` option if writing the file fails after the change was recorded. Use a new output path.

The central server verifies the signature with the configured public key, then checks the validity period and installation fingerprint match. Add `--license-revocation FILE` to check revocation evidence. For rotation, provide `--license-trust ID=FILE` once per still-trusted key. The issuer registry rejects using one ID for different public keys.

```sh
heemalscan-server --agent-pki-dir "$INSTALLATION_PKI" \
  --verify-license "$LICENSE_FILE" --license-trust seller-1="$TRUSTED_SELLER_PUBLIC_KEY"
```

The check outputs JSON for a signed license that matches the installation. Exit code zero means the license is active.

Format v1 uses compact JSON with fixed field order, sorted features, and RFC3339 UTC timestamps with second precision. The Ed25519 signature covers the artifact type and the canonical payload. Deviating formats are rejected, including duplicate fields. A revocation file needs to be accepted by an offline installation before revocation or transfer takes effect there. [Ed25519 documentation](https://pkg.go.dev/crypto/ed25519)

### License activation and agent quota

Apply migration `0014_license_activation.sql`. The central server requires PostgreSQL, HTTPS, and `--agent-pki-dir` pointing to the installation identity. Install the issuer public key with `--license-trust ID=FILE_PEM`. Admins use **License** to copy the fingerprint and import license or revocation files. Offline activation uses local verification.

For online activation, run the separate service from the issuer build. Use a TLS certificate matching the service origin. The registry is accessed by the activation service and the issuer CLI. The license signing key is used by the issuer CLI when issuing artifacts. The HTTPS service uses the TLS key for transport.

```sh
heemalscan-license-service --listen "$ISSUER_LISTEN" \
  --registry "$ISSUER_DIR/licenses.sqlite" --tls-cert "$ISSUER_TLS_CERT" --tls-key "$ISSUER_TLS_KEY"
```

After a license is issued for a customer fingerprint, issue a one-time code using the following command. Deliver the code through a private channel. The central server uses `--license-origin https://publisher-name.example` and, for a private HTTPS CA, `--license-ca FILE_PEM`.

```sh
heemalscan-license-issuer activation-code --registry "$ISSUER_DIR/licenses.sqlite" \
  --license-id "$LICENSE_ID" --expect-revision "$LICENSE_REVISION" --expires-in 24h
```

The central server exchanges the code over HTTPS and proves possession of the installation key using a one-time challenge. Retries from the same installation within the code's validity period return the same artifact. The issuer service stores only the code and challenge hashes. The active license status is checked with the issuer every 24 hours if an origin is configured. Service disruptions are reported on the dashboard and the central server applies validity from local evidence. Expiration reminders are available at thresholds of 30, 7, and 1 days.

Active status and available slots are required when issuing and exchanging enrollment tokens. A slot is used when an agent is successfully enrolled. Already-enrolled agents remain available when the quota drops or the license expires. Authorized scans, schedules, quarantine restore, and data access continue to operate. Paid update rights require an active license, a matching feature, and a covered release date. The paid package installation flow is covered in stage HS021.

The central server stores the highest observed time in PostgreSQL. When time moves backward by more than one minute, the central server displays an anomaly and records it in the license audit. Restart uses that highest time for validity checks. Store the PKI and database together with backups. Offline activation depends on distributing revocation evidence. Protection against copying by root and clock manipulation has limits on installations fully controlled by the administrator. [Central API contract](../../api/openapi.json)

## Signed update packages

Apply migration `0015_signed_updates.sql`. Configure the public key on the central server and agents through `--update-trust ID=FILE_PEM`. Use an Ed25519 key pair separate from the license key. During rotation, register both the old and new keys while old releases may still be selected. Use a new ID for releases signed with the new key.

| Type | Channel | License feature | Processing |
| --- | --- | --- | --- |
| `rules` | `baseline` | `paid_rules` | Rule JSON is validated by the engine. The central server and agent send selected rules as data to an isolated worker. |
| `signatures` | `malware-hashes` | `paid_rules` | The `HSSIG1` catalog is fully validated. The central server and agent match worker-computed SHA-256 hashes on the trusted side. [Hash catalog](SIGNATURES.md#hash-catalog-signatures) |
| `advisory` | `osv-packagist`, `osv-pypi`, `osv-npm`, `osv-go`, `ubuntu-2604-oci` | `paid_advisories` | OSV ZIP or Ubuntu OVAL `.xml.bz2` payloads use the same validation and dataset promotion as online updates. |
| `software` | `server-linux-amd64`, `agent-linux-amd64` | `paid_software` | Debian container structure is checked. Packages are available for download and installation through the HS022 installer and HS024 upgrade flows. |

Use `heemalscan-update-package` from the issuer build. Each release includes a channel, SemVer version, increasing serial, RFC3339 UTC release time, minimum engine version, and source provenance. For rules, the manifest version must match the JSON version. For advisories, provide the upstream data time through `--data-at`. The signature covers the manifest and SHA-256 digests for the entire payload. [Debian package format](https://manpages.debian.org/unstable/dpkg-dev/deb.5.en.html)

```sh
heemalscan-update-package pack --kind rules --channel baseline \
  --version "$RULE_VERSION" --serial "$RELEASE_SERIAL" \
  --released-at "$RELEASED_AT_UTC" --minimum-engine "$MINIMUM_ENGINE" \
  --provenance "$RELEASE_SOURCE" --key-id update-1 \
  --private-key "$UPDATE_SIGNING_KEY" --payload "$RULES_JSON" --out rules.hsupdate

heemalscan-update-package verify --package rules.hsupdate \
  --trust update-1="$TRUSTED_UPDATE_PUBLIC_KEY" --engine "$ENGINE_VERSION"
```

Admins import `.hsupdate` in **Updates**. The central server checks the signature, compatibility, package contents, license features, and release date before promotion. After the perpetual update period ends, packages with a still-covered release date can be imported while the license is active. Promoted advisory data along with provenance appears in **Advisories**. Importing a public `.hsadv` advisory package uses the public feed flow.

The central server retains up to six recent rule releases and three software candidates per channel. **Updates** supports reselecting stored artifacts and returning to built-in rules. **Advisories** handles dataset rollback. Resending the same package preserves the selection after rollback. The central server sends rule packages over mTLS. The agent verifies the signature and entitlement for new packages, then uses a valid local package when the central connection is lost. Rule changes trigger reconciliation of already-scanned files. [API contract](../../api/openapi.json)

Technical references are available at [OpenAPI 3.1.1](https://spec.openapis.org/oas/v3.1.1.html) and [PostgreSQL 15](https://www.postgresql.org/docs/15/ddl-constraints.html).
