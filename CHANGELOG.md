# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [1.0.0] - 2026-12-27

### Added

- `init`, `plan`, `stage`, `serve`, `status`, `package` and `verify` commands.
- Strict JSON policy with allowlisted files, environment variable names, minimal
  system metadata, size caps, email/IP toggles, custom patterns and literals.
- Metadata-only `plan` that never reads file contents.
- Fail-closed collection: relative regular UTF-8 files without NUL bytes,
  symlink/directory/missing/duplicate/traversal/size checks, destination safety.
- Layered redaction: structural JSON/JSONL redaction, sensitive key assignments
  in env/TOML/YAML-style text, PEM blocks, JWTs, bearer/basic tokens, provider
  keys, credentialed URLs, connection strings, e-mails by default, opt-in IPv4,
  home-directory paths, custom regex rules and global allowlist literals.
- Per-session random salt for stable `[REDACTED:class:token]` placeholders that
  correlate inside one bundle and are unlinkable across bundles.
- Mandatory localhost workbench: side-by-side original/redacted view, findings,
  per-file include/exclude, global keep-literal and redact-literal overrides,
  reviewer acknowledgement bound to a session fingerprint.
- `package` builds a deterministic zip only when the acknowledgement matches the
  current session state; writes manifest, REVIEW.md, redactions.jsonl,
  checksums.sha256 and `<bundle>.sha256`.
- Offline `verify` reads members in memory: path safety (no absolute paths,
  `..`, backslashes, duplicates, symlink entries), declared-vs-actual member
  equality, hashes, sizes, redaction counts, checksum file, residual pattern
  scan; optional sidecar digest reported separately.
- Original texts and the review salt stay in the local session directory and
  never enter the bundle.
