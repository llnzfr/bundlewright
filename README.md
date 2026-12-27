# bundlewright

![bundlewright banner](assets/banner.svg)

[![CI](https://github.com/llnzfr/bundlewright/actions/workflows/ci.yml/badge.svg)](https://github.com/llnzfr/bundlewright/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-f472b6.svg)](LICENSE)
![Dependencies: none](https://img.shields.io/badge/dependencies-none-34d399.svg)
![Watermark llnzfr](https://img.shields.io/badge/watermark-llnzfr-fbbf24.svg)

**Local-first support-bundle workbench.** Collect only allowlisted files, redact
them in layers, review the before/after output in a localhost workbench, and
export a hash-manifested zip only after a reviewer acknowledges it. Verify
bundles offline without extracting them.

Version 1.0.0 · Python 3.11+ · standard library only · MIT · `llnzfr`

---

## The problem

Support bundles are how teams debug customer systems without direct access, but
they leak secrets and personal data: tokens in logs, passwords in config, e-mail
addresses in stack traces, private keys in debug dumps. Sending a promise that
"production secrets were removed" is not enough:

- **Automated filters miss things** and frequently over-redact diagnostic data,
  so engineers start disabling them.
- **Support engineers cannot confidently approve** an artifact they never saw.
- **Recipients cannot check** that a bundle arrived intact or that the redacted
  output is what the sender reviewed.
- **Existing tools leave a gap**: many teams still hand-roll regex scrubbers;
  the closest 2026 tools are either archived, CLI-only, or tied to a specific
  platform. See [Research notes](#research-notes) for the sources checked during
  the 34-minute research window.

`bundlewright` makes the **review** the product, not an afterthought: export
stays locked until a named reviewer acknowledges the exact redacted files, and
later changes invalidate that acknowledgement.

```
policy.json ──plan──▶ metadata preview (contents are never opened)
     │
     └─stage──▶ local review session (originals + redacted copies + findings)
                    │
                    └─serve──▶ localhost workbench (before/after, include/exclude,
                    │            keep/redact literals) ──▶ reviewer acknowledgement
                    │
                    └─package──▶ support.bundle.zip (locked until acknowledged)
                                      │
                                      └─verify──▶ offline, in-memory, no extraction
```

## What it does

- **Strict JSON policy** — explicit file allowlist, environment variable names,
  optional minimal system metadata, size caps, e-mail/IP toggles, custom
  patterns, literal allowlist. Unknown fields are errors.
- **Metadata-only `plan`** — validates paths, symlinks, regular-file status,
  sizes, duplicates and limits without reading selected file contents.
- **Fail-closed collection** — refuses missing files, symlinks, directories,
  binaries/NUL bytes, invalid UTF-8, oversized files, path escapes and
  ambiguous destinations before writing any session.
- **Layered redaction** — structural JSON/JSONL, `.env` and TOML/YAML-style
  assignments, PEM private keys, JWTs, bearer/basic auth, provider keys,
  connection strings, credentialed URLs, home paths, e-mails (on by default),
  opt-in IPv4, custom regex rules, policy/reviewer allowlists and reviewer-added
  redact literals.
- **Stable per-session placeholders** — `[REDACTED:class:token]` lets reviewers
  correlate the same value inside one bundle; a random per-session HMAC salt
  makes tokens unlinkable across bundles. The salt and original snapshots never
  enter the bundle.
- **Mandatory before/after review** — localhost, token-protected workbench with
  side-by-side original/redacted panes, findings table, per-file include/exclude,
  global keep-literal and redact-literal overrides, and reviewer
  acknowledgement bound to a session fingerprint.
- **Deterministic packaging** — `package` builds a zip with `manifest.json`,
  `REVIEW.md`, `redactions.jsonl`, `checksums.sha256`, redacted `files/…` and a
  `<bundle>.zip.sha256` sidecar. Re-packaging the same acknowledged session
  produces identical bytes.
- **Offline verification** — reads the zip in memory, never extracts. Checks
  path safety, symlink/special members, duplicates, declared-vs-actual member
  equality, SHA-256/sizes, redaction records, checksum manifest, residual
  built-in patterns and optional sidecar digest.

## Quick start

```bash
python -m pip install .
bundlewright --version
# bundlewright 1.0.0 (llnzfr)

# 1. Inspect the example policy (metadata only)
bundlewright plan examples/policy.json

# 2. Collect and redact into a private local review session
bundlewright stage examples/policy.json --session review-session

# 3. Open the tokenized localhost workbench URL printed by serve
bundlewright serve review-session --port 8788
#   http://127.0.0.1:8788/?token=…

# 4. In the workbench: inspect originals vs redacted output, include/exclude
#    files, keep false positives or redact missed literals, then tick the
#    confirmation and acknowledge with your name.

# 5. Check the gate state, package, and verify before sending
bundlewright status review-session
bundlewright package review-session --out support.bundle.zip
bundlewright verify support.bundle.zip --checksum support.bundle.zip.sha256
```

Packaging before acknowledgement fails with exit code `1`:

```text
ERROR: review has not been acknowledged; run 'bundlewright serve' and acknowledge every file first
```

The example uses fake secrets shaped like real ones (PEM body, JWT, bearer
token, provider keys, database URLs, passwords, e-mails, customer IDs). Set the
example environment names before staging to see environment redaction with real
values:

```bash
APP_MODE=production REGION=eu-west OPENAI_API_KEY=not-a-real-key \
DB_PASSWORD=not-a-real-password \
bundlewright stage examples/policy.json --session review-session
```

### Commands

| Command | Purpose |
| --- | --- |
| `bundlewright init [--out policy.json]` | Write a starter policy; refuses to overwrite. |
| `bundlewright plan POLICY [--json]` | Metadata-only plan. Never opens selected files. |
| `bundlewright stage POLICY --session DIR [--json]` | Collect, redact and write a local review session. Refuses a non-empty session directory. |
| `bundlewright serve SESSION [--host 127.0.0.1] [--port 8788]` | Token-protected review workbench on loopback. |
| `bundlewright status SESSION [--json]` | Decisions, overrides, acknowledgement state, next command. |
| `bundlewright package SESSION --out FILE.zip [--json]` | Export the zip + sidecar; requires a current acknowledgement. |
| `bundlewright verify FILE.zip [--checksum FILE.sha256] [--json]` | Offline in-memory verification; optional sidecar digest. |

Exit codes: `0` success/verified; `1` blocked plan, failed collection,
unacknowledged/stale review, or failed verification; `2` invalid CLI usage,
invalid policy, missing file or malformed session.

## Policy reference

```json
{
  "schema_version": 1,
  "bundle": {
    "name": "acme-checkout-support",
    "description": "Allowlisted checkout diagnostics for a ticket",
    "max_file_bytes": 262144,
    "max_total_bytes": 2097152
  },
  "files": [
    {"source": "inputs/logs/checkout.log", "as": "logs/checkout.log"},
    {"source": "inputs/config/app.json", "as": "config/app.json"}
  ],
  "environment": ["APP_MODE", "REGION", "OPENAI_API_KEY"],
  "system": true,
  "redaction": {
    "emails": true,
    "ip_addresses": false,
    "custom": [
      {"id": "customer_id", "pattern": "CUST-[0-9]{6}", "class": "customer.id"}
    ],
    "allowlist": ["noreply@acme.example"]
  }
}
```

| Field | Rules |
| --- | --- |
| `schema_version` | Must be integer `1` (booleans rejected). |
| `bundle.name` | Required, 1–80 printable characters. |
| `bundle.description` | Optional, up to 500 characters. |
| `bundle.max_file_bytes` | Positive integer, default 1 MiB, must be ≤ total cap. |
| `bundle.max_total_bytes` | Positive integer, default 5 MiB, capped at 512 MiB. |
| `files[]` | `source` and `as` are relative POSIX-style paths. No absolute paths, backslashes, empty/`.`/`..` segments, trailing slash or control characters. Sources and destinations must be unique. `as` defaults to `source`. Sources resolve relative to the policy directory and must stay inside it; symlinks are refused. |
| `environment[]` | Up to 50 valid variable names. Values come from the process that runs `stage`. Names matching `SECRET`, `TOKEN`, `PASSWORD`, `PASS`, `API_KEY`, `ACCESS_KEY`, `PRIVATE_KEY`, `SIGNING_KEY`, `CREDENTIAL`, `AUTH`, `COOKIE`, `SESSION`, etc. are fully redacted even if their value looks harmless. Missing variables are stored as `<UNSET>`. |
| `system` | Boolean, default `false`. Adds minimal runtime metadata: OS, OS release, machine, Python version. No hostname or username. |
| `redaction.emails` | Boolean, default `true`. |
| `redaction.ip_addresses` | Boolean, default `false` (IPv4 is opt-in to avoid over-redaction). |
| `redaction.custom[]` | Up to 50 rules: `id` (`[a-z][a-z0-9_.-]{1,39}`), `pattern` (≤200 chars, no NUL/newlines, non-empty match, no nested-quantifier form such as `(a+)+`), optional `class` (default `custom.<id>`). |
| `redaction.allowlist[]` | Up to 200 exact literal strings (max 256 chars, no control chars, no placeholder text). Matched values are kept unchanged. |

Reserved destinations: `environment.json` and `system.json` (case-insensitive)
are generated by the `environment` and `system` fields and cannot be used in
`files[].as`. Unknown fields anywhere are rejected.

`plan` warns about sensitive-looking destination names (`config/password.txt`)
and sensitive environment variable names, but never prints values.

## Redaction layers

| Layer | Behaviour |
| --- | --- |
| JSON (`.json`) | Parses JSON; sensitive keys (password, token, secret, API key, credentials, authorization, signing key, camelCase and dotted variants) are replaced with `[REDACTED:secret.structural:…]`, whole values included. Remaining strings pass through text rules. Output is parsed again to prove validity. Invalid input falls back to text redaction with notice `json_parse_failed_text_redaction_used`. |
| JSONL / NDJSON | Each non-empty line is parsed and redacted structurally; findings include line numbers. Invalid JSONL falls back to text redaction with a notice. |
| `.env` files | Sensitive variable names are fully replaced (`secret.env`), other values pass through text rules; comments are scanned. |
| TOML | Sensitive assignments get quoted placeholders; if the input parsed as TOML it is parsed again after redaction. Invalid input is redacted as text with notice `toml_parse_failed_text_redaction_used`. |
| YAML | Block scalars (`|` / `>`) under sensitive keys are replaced as one value; line assignments are quoted to avoid turning `[REDACTED:…]` into a YAML flow sequence. Full YAML validation is not available in the standard library; files carry notice `yaml_structural_validation_not_available`. |
| Text/logs/config | Pattern rules and assignment rules run in order: policy custom rules, reviewer redact terms, PEM private keys, JWTs, connection strings, URL credentials, bearer tokens, basic auth, provider keys (`sk_live_…`, `ghp_…`, GitHub PATs, AWS `AKIA`/`ASIA`, Slack `xox…`, Google `AIza…`, `sk-…`), sensitive line assignments, inline JSON-like assignments, e-mails, opt-in IPv4, home-directory prefixes. |

Assignments preserve quoted values and always quote placeholders so YAML/TOML
values remain strings. Sensitive keys are over-matched rather than under-matched
(e.g. `token_count` is redacted). A placeholder is never redacted twice.

### Placeholders

`[REDACTED:<class>:<10 hex>]` where the token is
`HMAC-SHA-256(session_salt, class + "\0" + raw_value)[:10]`. Same class and
value give the same placeholder inside one session/bundle; a new random 32-byte
salt per session makes tokens differ across bundles. The salt is stored only in
the local `session.json`, never in the bundle, manifest or findings. Findings and
`redactions.jsonl` store rule, class, placeholder and location — never raw
values.

## The review workbench

`bundlewright serve SESSION` binds `127.0.0.1:8788` by default and prints a URL
with a random 24-byte token. Original snapshots are served only with that token.
The page uses no external assets and sets `Cache-Control: no-store`,
`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`,
`Referrer-Policy: no-referrer` and a restrictive CSP.

The workbench provides:

1. **File list** with include/exclude badge, original → redacted byte counts and
   findings count.
2. **Side-by-side panes** — original (local only) and redacted output with line
   numbers; placeholders are highlighted in the redacted pane.
3. **Findings table** — rule, class, placeholder and location for the selected
   file.
4. **Include / Exclude** — excluded files stay in the local session but are
   listed under `skipped` in the manifest and omitted from the zip.
5. **Literal overrides** — global across every file:
   - *Keep a false positive* adds an exact literal to the allowlist and
     re-redacts all files.
   - *Redact a missed literal* adds a literal rule (`manual.term`,
     `manual.redact`) and re-redacts all files. The literal is not stored in
     the bundle; only the placeholder and count are exported.
   - Chips can be removed; base policy allowlist entries are read-only here.
   - Keep and redact are mutually exclusive for the same literal.
6. **Reviewer acknowledgement** — requires a reviewer name (1–120 printable
   chars) and the confirmation checkbox. It writes `ack.json` with the session
   fingerprint (`SHA-256` over policy digest, overrides, per-file paths,
   decisions, redacted hashes, classes, rules and notices).

Every decision or override change invalidates `ack.json` and recomputes the
fingerprint. `package` calls `load_session()` (which re-verifies the stored
fingerprint and each redacted content hash) and `valid_ack()` before building.

Workbench HTTP API (all `/api/*` and `/` require `?token=…` or header
`X-Bundlewright-Token`; `GET /health` is unauthenticated):

| Method & path | Body | Effect |
| --- | --- | --- |
| `GET /` | — | Workbench HTML (no session data embedded). |
| `GET /api/session` | — | Summary: files, counts, overrides, ack state, next command. |
| `GET /api/file?path=files/…` | — | Original + redacted text, findings, hashes for one file. Destination aliases (`logs/app.log`) work too. |
| `POST /api/decision` | `{"path": "...", "decision": "include"\|"exclude"}` | Update decision, invalidate ack. |
| `POST /api/override` | `{"action": "keep"\|"redact"\|"unkeep"\|"unredact", "literal": "..."}` | Update global overrides, re-redact all files, invalidate ack. |
| `POST /api/ack` | `{"reviewer": "Name", "confirm": true}` | Bind acknowledgement to the current fingerprint. |

Body limit is 64 KiB; unsupported methods return `405`.

## Bundle layout

```
support.bundle.zip
├── manifest.json        schema, tool, watermark, bundle, review, policy summary,
│                        per-file path/sha256/size/redaction counts/notices,
│                        skipped (excluded) entries, totals
├── REVIEW.md            human-readable inventory, reviewer, ack time, verify steps, limits
├── redactions.jsonl     one JSON record per finding {file, rule, class, placeholder, location}
├── checksums.sha256     sha256sum-style lines for every member except itself
└── files/…              redacted UTF-8 content only
```

The manifest intentionally omits local source paths, original file hashes,
original content, session directory, the placeholder salt, custom regex
patterns, allowlist literals (only SHA-256 hashes of allowlisted literals are
included so offline residual scanning can skip them) and reviewer-added redact
literals (only a count). File names and paths are **not** redacted; rename `as`
in the policy when a name itself reveals context (`plan` warns about
sensitive-looking destination names).

Members are sorted, use fixed zip timestamps `2026-01-01T00:00:00` and Unix
regular-file attributes, so packaging the same acknowledged session twice
produces byte-identical archives and sidecars.

## Offline verification

`bundlewright verify` reads the archive into memory (`zipfile` over
`BytesIO`), never calls `extract*`, and applies size limits (256 MiB archive,
64 MiB declared uncompressed budget, 32 MiB per member, 5000 members). It
reports:

| Check | What passes |
| --- | --- |
| `manifest` | Valid UTF-8 JSON, `schema_version: 1`, bundle/review/files/totals shape, safe `files/…` paths, no duplicate paths. |
| `member_set` | Actual member names equal metadata files + declared file paths exactly; no extra files, no missing files, no directory entries. |
| `hashes` | Each declared file matches manifest SHA-256 and size, decodes as UTF-8, was readable/CRC-valid. |
| `redaction_records` | `redactions.jsonl` parses; placeholders are well formed; every referenced file is declared; per-file class/rule counts match manifest; every placeholder present in output text has a record. |
| `residual_scan` | Built-in rules (secrets, assignments, e-mails when enabled, IPv4 when enabled, home paths) find no raw matches in redacted files; placeholders, `<UNSET>` and allowlisted literals (by hash) are skipped. |
| `checksums` | `checksums.sha256` is well formed, lists exactly the bundle members other than itself, and every digest matches. |
| `path_safety` | No unsafe path (absolute, drive letter, backslash, `..`/`.`/empty segment, control chars), no symlink/special/encrypted members, no duplicates, archive limits respected. |
| `sender_digest` | `not_provided`, `matched`, `mismatch` or `invalid` for the optional sidecar. A mismatch fails verification. |

The JSON report contains `ok`, per-check statuses, `sender_digest`, `summary`
and `violations` (`code`, optional `member`, optional `detail`). Violations
never include raw secret values. Custom regex rules and reviewer redaction
literals are not re-run during verification because their text is intentionally
absent from the bundle; `residual_scan` covers built-in rules only.

## Security model and honest limits

- **Redaction is not anonymization.** Pattern and policy rules cannot find
  unknown secret formats, encoded/encrypted payloads, images, free-form
  narrative PII, or data in names. Read the files and verify before sharing.
- **The local review session is sensitive.** `session.json` contains original
  snapshots and the per-session salt, so the keep/redact preview can be
  recomputed. It is written with restrictive permissions where the OS supports
  it and never copied into the bundle. Delete the session directory after
  packaging if you do not need to retain the audit copy.
- **The acknowledgement is a local review gate, not a cryptographic
  signature.** Anyone with write access to `session.json` and `ack.json` can
  produce an acknowledgement. The fingerprint detects accidental edits and
  stale approvals, not a malicious local administrator.
- **The sidecar digest is not sender authentication.** It detects accidental
  corruption or a changed zip when the checksum travels through a trusted
  channel. If an attacker can replace both files, use a separate authenticated
  channel for the digest.
- **YAML is not structurally validated** with the standard library; block
  scalars and assignments are handled, but complex YAML anchors/flow mappings
  should be reviewed manually. JSON, JSONL (valid input) and TOML (valid input)
  are re-parsed after redaction.
- **Custom regex rules use Python `re`** on trusted local policy files. Basic
  nested-quantifier patterns are rejected and patterns are length-limited, but
  this is not RE2. Do not run untrusted policies.
- **Files are collected from a local mutable filesystem.** `stage` re-checks
  regular-file type, symlinks and sizes at read time, and limits reads to
  `max_file_bytes + 1`; avoid staging while an untrusted process can rewrite
  your inputs.
- **Excluded files are omitted, not redacted.** Their names can still appear
  in `manifest.json` under `skipped` and in `REVIEW.md`; use safe `as` names.
- **Original filenames and repository names are not redacted.** Rename with
  `as`; `plan` warns for names matching sensitive-looking words.
- **Binaries, images and non-UTF-8 files are refused** rather than passed
  through or guessed at.
- **Standard zip only.** Encrypted zips are rejected by `verify`; bundles are
  plain zip archives whose confidentiality depends on the channel you use to
  send them.

## Research notes

Research window: **2026-12-27 16:37:07 UTC → 17:11:14 UTC (34 min 7 s real)**,
with clock-checked start/end timestamps recorded in the companion tracker.
Problem selected: support-bundle redaction lacks a maintained, local-first tool
where human before/after review gates export and where the recipient can verify
a hash manifest offline.

Sources checked:

- [CAOShurong/scrubproof](https://github.com/CAOShurong/scrubproof) — archived;
  local review of redaction output with collected evidence, manifest hashes and
  verify-like checks. Confirms the workflow is wanted, but the project is not
  maintained.
- [safe-bundle 1.1.0 docs (docs.rs)](https://docs.rs/crate/safe-bundle/latest) —
  Rust CLI with allowlisted policy, redaction and manifest; manual review is
  not an interactive before/after gate, and verification/extraction ergonomics
  differ.
- [dograh-hq discussion #1159](https://github.com/orgs/dograh-hq/discussions/1159) —
  support-bundle collection/redaction design: explicit allowlist, plan before
  build, fail-closed checks, never collect raw env values, review and manifest.
- [troubleshoot.sh redact built-ins](https://troubleshoot.sh/docs/redact/built-in) —
  platform-specific redaction built-ins for Kubernetes troubleshoot bundles;
  shows useful default classes (PEM, JWT, cloud keys, emails) but is not a
  general local workbench.
- [hashgraph/solo-weaver issue #1467](https://github.com/hashgraph/solo-weaver/issues/1467) —
  another team in 2026 asking how to sanitize sensitive env/config/log data in
  bundles; evidence that teams keep reimplementing scrubbers.
- [hasamba/DFIR-Companion issue #1735](https://github.com/hasamba/DFIR-Companion/issues/1735) —
  DFIR bundle sanitization request in 2026; reinforces the gap for a reusable
  review gate.

Design decisions taken from the research: allowlist-first policy; metadata-only
`plan`; fail-closed collection; layered structural + pattern redaction; stable
per-bundle placeholders that are unlinkable across bundles; review before/after
as the central UX with keep/redact literal overrides; export locked by a
fingerprinted reviewer acknowledgement; manifest without source paths, original
hashes, regex text or raw values; offline verify without extraction; honest
limits (not "anonymization"). The JSON policy and stdlib-only Python runtime
keep installation to a single `pip install .`.

## Tests and CI

- **152 automated tests** cover policy validation, metadata-only planning,
  every redaction layer and pattern, placeholders, JSON/TOML/YAML/env handling,
  residual scanning, fail-closed collection, session state, review gating,
  overrides, deterministic packaging, leak checks, workbench HTTP API/auth/
  headers, CLI exit codes and adversarial zip verification (traversal, absolute
  paths, symlinks, special files, duplicates, tampering, residual secrets,
  unrecorded placeholders, checksum mismatches).
- Run locally:

  ```bash
  PYTHONPATH=src python -m unittest discover -s tests -v
  ```

- GitHub Actions CI runs on Ubuntu with Python 3.11, 3.12, 3.13 and 3.14, plus
  Windows with Python 3.12, and includes CLI smoke tests against the example
  policy.
- Demo verified locally on Python 3.12.16 (Windows): `plan` clean, `stage`
  produced 6 entries and 13 redactions for the sample, `serve` tests passed,
  `package` produced a verified bundle, and a raw-string scan of every zip
  member found none of the example secrets, source paths, original hashes, or
  session salt; allowlisted `noreply@acme.example` stayed visible.

## Roadmap

- Optional PyYAML/ruamel parser for full YAML structural validation while
  keeping the stdlib-only default.
- Image/PDF metadata stripping previews and optional OCR redaction plugin.
- Policy templates for common stacks and a `bundlewright policy explain`
  renderer.
- Multi-reviewer approvals and detached signatures (SSH/GPG) over the
  manifest, kept separate from the local ack gate.
- Streaming verify for archives larger than the in-memory limit.
- Re2-compatible custom pattern engine when an optional dependency is present.
- Saved review audit ledger with hash-chained entries for teams that need
  traceability.
- Bundle viewer command for recipients to inspect a verified archive without
  extracting it.

## License

MIT © 2026 llnzfr. See [LICENSE](LICENSE). Banner `assets/banner.svg` is
original to this project.

## Support this project

If this tool saves you time, you can support its development with crypto:

| Coin | Address |
| --- | --- |
| Bitcoin (BTC) | `bc1qnj5js9852vjmumhcdaha4mnhc7xts35s72cgwj` |
| Ethereum (ETH and EVM chains) | `0x4d294f2d6Aa0561c57BaBF7Bb232F51cC478Ccbe` |
| Solana (SOL) | `2td52UovFixDkG745QpEkVZaACpBnH1EdDWKej9oihLy` |

More about me at [7owy.fun](https://7owy.fun) · GitHub [@llnzfr](https://github.com/llnzfr).
