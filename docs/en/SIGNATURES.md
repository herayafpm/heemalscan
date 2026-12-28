# Rule Packages and Signatures

> [Bahasa Indonesia](../SIGNATURES.md) | **English**

The built-in baseline (`internal/detect/baseline.json`, version 1.2.0) contains only heuristics and one synthetic diagnostic hash. Real malware signatures are not included in the repository. Signatures are delivered as signed rule packages via the `baseline` channel under the `paid_rules` license feature. The issuance and import flow is in [signed update packages](DATABASE-API.md#signed-update-packages).

## Limits enforced by the engine

The validator rejects packages that violate the following limits, so a package cannot enable actions outside the policy:

| Rule type | Category | Allowed action | Additional condition |
| --- | --- | --- | --- |
| `sha256` | `malware`, `backdoor`, `diagnostic` | `review`; `quarantine_candidate` only for categories other than `diagnostic` | `quarantine_candidate` requires `high` confidence and `high` or `critical` severity. Must omit `languages` and `all_of`. |
| `pattern` | `backdoor`, `malware` | `review` | `high` confidence requires at least two signals. |
| `obfuscation` | `obfuscation` | `review` | `low` confidence, `low` or `medium` severity. |
| `secret` | `secret` | `notify` | Findings are always masked. |

A single package contains up to 128 rules and 256 KiB. One text rule uses up to four RE2 regular expressions (max 512 characters, must not match the empty string) and one to four languages from `php`, `javascript`, `typescript`, `python`, or `all`. By default all signals must match on the same line. A `pattern` rule with at least two signals and confidence other than `high` may use `window` 2–8 so signals may be spread across several consecutive lines; blank lines, comments, and overly long lines still count as distance. Comment lines are skipped by `pattern` rules. Older builds reject the unknown `window` field, so windowed rule packages need `--minimum-engine` equal to the first build that supports it.

## Hash catalog (`signatures`)

Rule packages are limited to 128 rules and sent to workers on every inspection, so they are not suitable for thousands of hashes. The hash catalog uses its own package kind, `signatures` on the `malware-hashes` channel, with the `paid_rules` license feature. The catalog is matched by the trusted side (agent and central server) against SHA-256 values returned by workers, so its size does not add per-file cost.

Text format, one entry per line, single-space separator and LF line ending (CRLF, tabs, and blank lines are rejected):

```text
HSSIG1 2026.11.30
<sha256 huruf kecil> <malware|backdoor> <high|critical> <kode-keluarga>
```

Limits: 250,000 entries and 24 MiB per catalog; hashes must not be duplicated; family codes use the rule code pattern (`^[a-z][a-z0-9_.-]{0,63}$`). The version on the first line must match the manifest version. A matching hash produces a `signature.exact-hash` finding with `high` confidence and `quarantine_candidate` action; the family code becomes the evidence code. Parsing 250,000 entries takes about 0.4 seconds and about 130 MB of temporary allocation on a development laptop.

```sh
heemalscan-update-package pack --kind signatures --channel malware-hashes \
  --version "$CATALOG_VERSION" --serial "$RELEASE_SERIAL" \
  --released-at "$RELEASED_AT_UTC" --minimum-engine "$MINIMUM_ENGINE" \
  --provenance "$RELEASE_SOURCE" --key-id update-1 \
  --private-key "$UPDATE_SIGNING_KEY" --payload catalog.txt --out signatures.hsupdate
```

### Flow in the central server and agent

Apply migration `0018_signature_catalogs.sql`. The admin imports the catalog `.hsupdate` in **Updates**; the central server verifies the signature, version, catalog content, and `paid_rules` entitlement, then stores up to three catalog releases. **Updates** can re-select a stored version or disable the catalog.

- Dashboard upload: after the worker finishes and the hash matches the staging hash, the central server matches the file's SHA-256 against the selected catalog. Catalog parse results are kept in memory per envelope.
- Agent: the agent fetches the catalog via `GET /agent/v1/signatures` (mTLS, ETag), verifies the signature and license entitlement, then stores it as `signatures.hsupdate` (mode 0600) in the identity directory, separate from the SQLite queue. Releases outside license entitlement are not installed and the old catalog remains in use. A 204 response deletes the local catalog.
- Agent scan: the catalog is re-verified before each scan or watcher refresh, and parse results are kept per digest. Matching is done after the worker returns hashes. The catalog is not part of the target cache key; cached results are only re-checked if the catalog status for that file's hash changes (a new hash is added or revoked).
- Automatic quarantine still follows the target policy. Catalog findings qualify as `quarantine_candidate` only for primary files that are fully inspected. Findings, observation reports to the central server, and quarantine evidence record `signature.exact-hash` along with the catalog version (`rule_version`), separate from the rule package version.

### Hash sources and registries

Decision of 1 December 2026, updated 28 December 2026: the catalog can be populated from self-verified case hashes and from the free CC0-1.0 Aprensec feed. Commercial subscriptions can be added later as a separate source once usage and redistribution rights are agreed. MalwareBazaar (abuse.ch) terms do not grant an open license for commercial use and mention possible paid subscription through Spamhaus, so that data is not used without an agreement.

#### Free Aprensec feed

For real malware hashes without a license fee, `heemalscan-update-package catalog fetch --registry aprensec.hsreg` downloads the Aprensec CSV feed at `https://www.aprensec.com/feeds/hashes/malware/aprensec-malware.csv`. According to the feed page and the dataset metadata (JSON-LD) on 28 December 2026, the file hashes are **CC0-1.0**, so they may be used and redistributed, including in a product. The feed needs no account or API key, is rebuilt nightly after 04:30 UTC, and according to Aprensec only lists hashes confirmed by at least two independent sources and not known-good files. A probe on 28 December 2026 contained 3,578 hashes across 105 families; coverage is much smaller than commercial feeds and quality depends on the third party.

`catalog fetch` checks the CSV header, lowercase SHA-256 format, column count, and duplicate hashes; data that does not match is rejected before the registry changes. Each hash is recorded with category `malware`, severity `high`, source `aprensec`, and family code `aprensec.<family-name>` (for example `aprensec.emotet`; an empty or invalid name becomes `aprensec.unknown`). The `--category`, `--severity`, `--source`, and `--url` options support other policies or a mirror. A comment above the new entries records the assumed license, URL, response SHA-256, entry count, and newest `listed` date as provenance.

```sh
# Download or refresh the Aprensec registry outside the repository.
heemalscan-update-package catalog fetch --registry aprensec.hsreg

# Include the Aprensec registry in catalog build with other sources.
heemalscan-update-package catalog build --version 2026.12.28 --out catalog.txt \
  own.hsreg aprensec.hsreg
```

`catalog fetch` is safe to repeat: hashes already recorded with the same classification are skipped. Downloaded data is not stored in the repository; only the registry and catalog on the issuer side are kept. Put the `own` registry before `aprensec.hsreg` in `catalog build` to override the feed's classification for specific cases, then package and sign the catalog with `pack --kind signatures` as above. Re-check Aprensec's terms and license periodically because third-party feeds can change format, license, or availability; format changes are rejected by `catalog fetch`. Evaluate false positives before tightening quarantine policy.

#### Release catalog and automation

`scripts/refresh-aprensec.mjs` runs `catalog fetch`, `catalog build`, `pack --kind signatures`, and `verify` in one step. The script accepts `--out`, `--package`, `--private-key`, `--public-key`, `--key-id`, `--minimum-engine`, `--version`, `--serial`, and `--url`; values can also come from `HEEMALSCAN_UPDATE_PACKAGE`, `HEEMALSCAN_UPDATE_SIGNING_KEY`, `HEEMALSCAN_UPDATE_PUBLIC_KEY`, `HEEMALSCAN_CATALOG_VERSION`, and `HEEMALSCAN_MINIMUM_ENGINE`. The default version is derived from the feed's `listed_max` date (`YYYY.M.D`) and the serial from `YYYYMMDD`; the output is `aprensec.hsreg`, `malware-hashes.txt`, `malware-hashes.hsupdate`, `aprensec-catalog.json`, and the public key `heemalscan-<key-id>.pem`.

The `Aprensec catalog refresh` workflow runs daily at 05:15 UTC (after the feed is rebuilt) and can be dispatched manually. It builds `heemalscan-update-package`, runs the script with the `update-1` private key from repository secrets, then uploads the signed catalog and metadata as an Actions artifact retained for 30 days. The `Release assets` workflow also runs the same script during release and attaches `heemalscan-malware-hashes.hsupdate`, `heemalscan-malware-hashes.txt`, `heemalscan-malware-hashes.json`, and `heemalscan-update-1.pem` to the release assets. The `update-1` public key is in `packaging/update-trust/update-1.pem`.

```sh
heemalscan-update-package verify --package heemalscan-malware-hashes.hsupdate \
  --trust update-1=heemalscan-update-1.pem --engine 0.3.1
```

Install the `heemalscan-update-1.pem` public key as `/etc/heemalscan-server/update-trust/update-1.pem` and on agents through `--update-trust update-1=...`, ensure the license has the `paid_rules` feature, then import the `.hsupdate` on the **Updates** page. The central server checks increasing serial and catalog version; daily artifacts use a time-based version `YYYY.MMDD.<minute>` and Unix-second serial so they keep increasing when run repeatedly on the same day.

The daily workflow also publishes the latest catalog copy to `https://herayafpm.github.io/heemalscan/catalog/` with stable names `heemalscan-malware-hashes.hsupdate`, `heemalscan-malware-hashes.txt`, `heemalscan-malware-hashes.json`, `heemalscan-update-1.pem`, and `SHA256SUMS`, so operators can download it without a GitHub login. The landing page `https://herayafpm.github.io/heemalscan/` provides APT setup instructions and catalog links with the latest version. The `catalog/` directory is preserved when a release publishes the APT repository at the same site root; both workflows share the `gh-pages` concurrency group so they do not overwrite each other.

The `update-1` private key and the APT archive GPG key are stored only as repository secrets (`HEEMALSCAN_UPDATE_PRIVATE_KEY` and `HEEMALSCAN_APT_GPG_PRIVATE_KEY`) and in an encrypted offline copy on the publisher machine. The repository contains only public keys under `packaging/update-trust/` and `packaging/apt/`; never commit private keys.

The issuer keeps one registry per source (`.hsreg`) outside the repository. The registry records hash, category, severity, family code, and source code, plus `#` comments for case numbers. The registry is not sent to customers; the catalog only contains hashes and their classifications.

```text
HSREG1
# kasus 2026-12-001
<sha256> backdoor critical webshell.php-generic own
```

```sh
# Catat sampel yang sudah diverifikasi manual; berkas hanya dibaca untuk dihitung hash-nya.
heemalscan-update-package catalog add --registry own.hsreg --source own \
  --category backdoor --severity critical --family webshell.php-generic \
  --note "kasus 2026-12-001" sampel1.php sampel2.php

# Hash dari sumber lain tanpa berkas sampel, satu registri per sumber.
heemalscan-update-package catalog add --registry vendor.hsreg --source vendor \
  --category malware --severity high --family vendor.botnet --sha256 <sha256>

# Gabungkan registri; urutan argumen menentukan prioritas bila hash sama diklasifikasikan berbeda.
heemalscan-update-package catalog build --version 2026.12.1 --out catalog.txt own.hsreg vendor.hsreg
```

`catalog add` skips hashes already recorded with the same classification and rejects the same hash with a different classification. `catalog build` produces a deterministic sorted catalog, validates it with the engine parser, then prints the number of entries per source and hashes whose classification was overridden by a higher-priority registry. Pack the catalog with `pack --kind signatures` as in the example above. Malware samples are stored outside the repository and are never executed by this tool.

Hashes only match identical files. The catalog is effective for malware distributed unchanged, whereas webshells modified per attack still rely on heuristic rules.

## Authoring hash signatures

1. Collect samples from sources with clear licensing and store provenance (origin, date, usage rights). Do not copy signatures from licensed sources that prohibit redistribution.
2. Compute SHA-256 of the entire file. A hash only matches the exact same file; a one-byte change evades it.
3. Write a `sha256` rule with `evidence` as a fixed code, for example `known_webshell_hash`. Use `review` first. Raise to `quarantine_candidate` only when the sample has been manually verified and confidence is `high`.
4. Validate: `heemalscan-worker --validate-rules < aturan.json`.
5. Test on the corpus: add a synthetic fixture that produces the same hash for the `policy` group ([how to reproduce](../../tests/corpus/README.en.md)). Do not include real malware samples in the repository; use synthetic content whose hash is embedded in the test package.
6. Measure noise by scanning legitimate codebases before publishing, as done in [HS033 validation](VALIDATION.md#baseline-110-detection-rule-validation-hs033).

## Publishing

Raise the JSON `version` and release `serial` on every new package. Packaging and verification examples are listed in the update package guide. The `baseline` 1.2.0 package was tested by packaging and verifying it with a temporary key. Release builds report engine version `0.3.1`; packages with `--minimum-engine 0.1.0-dev` remain compatible with those builds.
