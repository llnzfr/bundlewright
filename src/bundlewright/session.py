"""Review session state, acknowledgement binding and deterministic packaging."""

from __future__ import annotations

import copy
import hashlib
import json
import os
import tempfile
import zipfile
from datetime import datetime, timezone
from pathlib import Path

from . import WATERMARK, __version__
from .policy import canonical_digest, policy_rule_summary
from .redactor import (
    RedactionError,
    Redactor,
    allowlist_hashes,
    count_findings,
    redact_environment_json,
)

SCHEMA_VERSION = 1
FIXED_ZIP_TIME = (2026, 1, 1, 0, 0, 0)


class SessionError(Exception):
    """Operational error while handling a review session or bundle."""


class ReviewRequired(SessionError):
    """Packaging was requested without a current reviewer acknowledgement."""


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def compute_fingerprint(session: dict) -> str:
    material = {
        "policy_digest": session["policy_digest"],
        "overrides": session["overrides"],
        "files": [
            {
                "path": entry["path"],
                "decision": entry["decision"],
                "redacted_sha256": entry["redacted_sha256"],
                "classes": entry["classes"],
                "rules": entry["rules"],
                "notices": entry["notices"],
            }
            for entry in session["files"]
        ],
    }
    return canonical_digest(material)


def build_entry(
    *,
    kind: str,
    path: str,
    dest: str,
    source: str,
    original_text: str,
    redacted_text: str,
    findings: list[dict],
    notices: list[str],
    original_bytes: bytes | None = None,
) -> dict:
    classes, rules = count_findings(findings)
    redacted_bytes = redacted_text.encode("utf-8")
    original_data = original_bytes if original_bytes is not None else original_text.encode("utf-8")
    return {
        "path": path,
        "dest": dest,
        "source": source,
        "kind": kind,
        "original_text": original_text,
        "redacted_text": redacted_text,
        "original_sha256": _sha256(original_data),
        "original_size": len(original_data),
        "redacted_sha256": _sha256(redacted_bytes),
        "redacted_size": len(redacted_bytes),
        "findings": findings,
        "classes": classes,
        "rules": rules,
        "notices": list(notices),
        "decision": "include",
    }


def _apply_entry_redaction(entry: dict, redactor: Redactor) -> None:
    try:
        if entry["kind"] == "environment":
            redacted, findings = redact_environment_json(entry["original_text"], redactor)
        else:
            redacted, findings, notices = redactor.redact_file(entry["original_text"], entry["dest"])
            entry["notices"] = notices
    except RedactionError as exc:
        raise SessionError(f"cannot re-redact {entry['path']}: {exc}") from exc
    classes, rules = count_findings(findings)
    data = redacted.encode("utf-8")
    entry["redacted_text"] = redacted
    entry["findings"] = findings
    entry["classes"] = classes
    entry["rules"] = rules
    entry["redacted_size"] = len(data)
    entry["redacted_sha256"] = _sha256(data)


def make_redactor(session: dict, overrides: dict | None = None) -> Redactor:
    overrides = overrides if overrides is not None else session["overrides"]
    return Redactor(
        session["policy"]["redaction"],
        salt=bytes.fromhex(session["salt"]),
        extra_allowlist=overrides.get("allowlist", []),
        extra_redact_terms=overrides.get("redact_terms", []),
    )


def _atomic_write_text(path: Path, text: str, mode: int | None = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
        if mode is not None:
            try:
                os.chmod(tmp_name, mode)
            except OSError:
                pass
        os.replace(tmp_name, path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def save_session(session_dir: str | Path, session: dict) -> Path:
    directory = Path(session_dir)
    directory.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(directory, 0o700)
    except OSError:
        pass
    target = directory / "session.json"
    _atomic_write_text(target, json.dumps(session, ensure_ascii=False, indent=2) + "\n", 0o600)
    return target


def _session_file(session_dir: str | Path) -> Path:
    path = Path(session_dir)
    if path.is_file():
        return path
    return path / "session.json"


def load_session(session_dir: str | Path) -> dict:
    path = _session_file(session_dir)
    try:
        raw = path.read_text(encoding="utf-8")
    except FileNotFoundError as exc:
        raise SessionError(f"session not found: {path}") from exc
    except OSError as exc:
        raise SessionError(f"cannot read session: {exc}") from exc
    try:
        session = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise SessionError(f"session.json is not valid JSON: {exc.msg}") from exc
    if not isinstance(session, dict) or session.get("schema_version") != SCHEMA_VERSION:
        raise SessionError("unsupported or malformed session.json")
    for key in ("policy", "policy_digest", "salt", "files", "overrides", "fingerprint"):
        if key not in session:
            raise SessionError(f"session.json is missing '{key}'")
    if not isinstance(session["files"], list) or not isinstance(session["overrides"], dict):
        raise SessionError("session.json has malformed files or overrides")
    try:
        bytes.fromhex(session["salt"])
    except (TypeError, ValueError) as exc:
        raise SessionError("session.json has an invalid placeholder salt") from exc
    expected = compute_fingerprint(session)
    if expected != session["fingerprint"]:
        raise SessionError("session.json is inconsistent: fingerprint mismatch (file edited outside the workbench?)")
    for entry in session["files"]:
        if _sha256(entry["redacted_text"].encode("utf-8")) != entry["redacted_sha256"]:
            raise SessionError(f"session content hash mismatch for {entry.get('path', '?')}")
    return session


def _ack_file(session_dir: str | Path) -> Path:
    path = Path(session_dir)
    directory = path.parent if path.is_file() else path
    return directory / "ack.json"


def invalidate_ack(session_dir: str | Path) -> None:
    try:
        _ack_file(session_dir).unlink()
    except FileNotFoundError:
        pass


def acknowledge(session_dir: str | Path, session: dict, reviewer: str) -> dict:
    if not isinstance(reviewer, str):
        raise SessionError("reviewer name must be text")
    clean = reviewer.strip()
    if not clean or len(clean) > 120 or any(ord(ch) < 32 for ch in clean):
        raise SessionError("reviewer name must be 1-120 printable characters")
    included = sum(1 for e in session["files"] if e["decision"] == "include")
    excluded = sum(1 for e in session["files"] if e["decision"] == "exclude")
    if included + excluded != len(session["files"]):
        raise SessionError("every file needs an include or exclude decision")
    ack = {
        "schema_version": 1,
        "tool": "bundlewright",
        "tool_version": __version__,
        "watermark": WATERMARK,
        "session_fingerprint": session["fingerprint"],
        "reviewer": clean,
        "acknowledged_at": utc_now(),
        "files_included": included,
        "files_excluded": excluded,
        "confirm": True,
    }
    _atomic_write_text(_ack_file(session_dir), json.dumps(ack, ensure_ascii=False, indent=2) + "\n", 0o600)
    return ack


def read_ack(session_dir: str | Path) -> dict | None:
    path = _ack_file(session_dir)
    try:
        raw = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise SessionError(f"cannot read acknowledgement: {exc}") from exc
    try:
        ack = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise SessionError("ack.json is not valid JSON") from exc
    if not isinstance(ack, dict):
        raise SessionError("ack.json is malformed")
    return ack


def valid_ack(session_dir: str | Path, session: dict, ack: dict | None = None) -> dict:
    ack = ack if ack is not None else read_ack(session_dir)
    if not ack:
        raise ReviewRequired("review has not been acknowledged; run 'bundlewright serve' and acknowledge every file first")
    if ack.get("confirm") is not True:
        raise ReviewRequired("acknowledgement is not confirmed")
    reviewer = ack.get("reviewer")
    if not isinstance(reviewer, str) or not reviewer.strip():
        raise ReviewRequired("acknowledgement has no reviewer name")
    if ack.get("session_fingerprint") != session["fingerprint"]:
        raise ReviewRequired("acknowledgement is stale: the session changed after review; reopen the workbench and acknowledge again")
    included = sum(1 for e in session["files"] if e["decision"] == "include")
    excluded = sum(1 for e in session["files"] if e["decision"] == "exclude")
    if ack.get("files_included") != included or ack.get("files_excluded") != excluded:
        raise ReviewRequired("acknowledgement file counts do not match the session")
    return ack


def set_decision(session_dir: str | Path, session: dict, path: str, decision: str) -> dict:
    if decision not in ("include", "exclude"):
        raise SessionError("decision must be 'include' or 'exclude'")
    target = next((e for e in session["files"] if e["path"] == path or e["dest"] == path), None)
    if target is None:
        raise SessionError(f"unknown session file: {path}")
    if target["decision"] == decision:
        return session
    target["decision"] = decision
    invalidate_ack(session_dir)
    session["fingerprint"] = compute_fingerprint(session)
    save_session(session_dir, session)
    return session


def validate_literal(literal: str, label: str = "literal") -> str:
    if not isinstance(literal, str):
        raise SessionError(f"{label} must be text")
    if literal != literal.strip():
        raise SessionError(f"{label} cannot start or end with whitespace")
    if len(literal) < 2 or len(literal) > 256:
        raise SessionError(f"{label} must be 2-256 characters long")
    if any(ord(ch) < 32 for ch in literal):
        raise SessionError(f"{label} cannot contain control characters or newlines")
    if "[REDACTED:" in literal:
        raise SessionError(f"{label} cannot contain redaction placeholder text")
    return literal


def override_literal(session_dir: str | Path, session: dict, action: str, literal: str) -> tuple[dict, bool]:
    """Apply keep/redact/unkeep/unredact; return (session, changed)."""
    if action not in ("keep", "redact", "unkeep", "unredact"):
        raise SessionError("action must be keep, redact, unkeep or unredact")
    literal = validate_literal(literal)
    overrides = session["overrides"]
    base_allow = set(session["policy"]["redaction"]["allowlist"])
    allow = list(overrides.get("allowlist", []))
    redact_terms = list(overrides.get("redact_terms", []))
    changed = False
    if action == "keep":
        if literal in base_allow or literal in allow:
            return session, False
        if literal in redact_terms:
            raise SessionError("literal is currently marked for redaction; remove that override first")
        allow.append(literal)
        changed = True
    elif action == "unkeep":
        if literal in allow:
            allow.remove(literal)
            changed = True
        elif literal in base_allow:
            raise SessionError("literal comes from the policy allowlist; edit the policy and re-stage instead")
        else:
            return session, False
    elif action == "redact":
        if literal in redact_terms:
            return session, False
        if literal in base_allow or literal in allow:
            raise SessionError("literal is currently kept; remove it from the keep list first")
        redact_terms.append(literal)
        changed = True
    elif action == "unredact":
        if literal in redact_terms:
            redact_terms.remove(literal)
            changed = True
        else:
            return session, False
    if not changed:
        return session, False
    new_overrides = {"allowlist": allow, "redact_terms": redact_terms}
    redactor = make_redactor(session, overrides=new_overrides)
    new_entries: list[dict] = []
    try:
        for entry in session["files"]:
            clone = dict(entry)
            _apply_entry_redaction(clone, redactor)
            new_entries.append(clone)
    except SessionError:
        raise
    candidate = dict(session)
    candidate["overrides"] = new_overrides
    candidate["files"] = new_entries
    candidate["fingerprint"] = compute_fingerprint(candidate)
    # Commit only after every file re-redacted successfully.
    session["overrides"] = new_overrides
    session["files"] = new_entries
    session["fingerprint"] = candidate["fingerprint"]
    invalidate_ack(session_dir)
    save_session(session_dir, session)
    return session, True


def session_summary(session_dir: str | Path, session: dict) -> dict:
    ack = None
    ack_error = None
    try:
        ack = valid_ack(session_dir, session)
    except ReviewRequired as exc:
        ack_error = str(exc)
    except SessionError as exc:
        ack_error = str(exc)
    classes: dict[str, int] = {}
    rules: dict[str, int] = {}
    included = 0
    excluded = 0
    files_out = []
    for entry in session["files"]:
        if entry["decision"] == "include":
            included += 1
            for key, value in entry["classes"].items():
                classes[key] = classes.get(key, 0) + value
            for key, value in entry["rules"].items():
                rules[key] = rules.get(key, 0) + value
        else:
            excluded += 1
        files_out.append({
            "path": entry["path"],
            "dest": entry["dest"],
            "source": entry["source"],
            "kind": entry["kind"],
            "decision": entry["decision"],
            "original_size": entry["original_size"],
            "redacted_size": entry["redacted_size"],
            "redacted_sha256": entry["redacted_sha256"],
            "findings_count": len(entry["findings"]),
            "classes": entry["classes"],
            "rules": entry["rules"],
            "notices": entry["notices"],
        })
    base_allow = session["policy"]["redaction"].get("allowlist", [])
    overrides = session["overrides"]
    return {
        "watermark": WATERMARK,
        "tool_version": __version__,
        "bundle": session["bundle"],
        "session_dir": str(Path(session_dir)),
        "fingerprint": session["fingerprint"],
        "policy_digest": session["policy_digest"],
        "reviewed": ack is not None,
        "ack": ack,
        "ack_error": ack_error,
        "acknowledged_at": ack["acknowledged_at"] if ack else None,
        "reviewer": ack["reviewer"] if ack else None,
        "files": files_out,
        "counts": {
            "files_included": included,
            "files_excluded": excluded,
            "files_total": len(session["files"]),
            "redactions": sum(classes.values()),
            "by_class": dict(sorted(classes.items())),
            "by_rule": dict(sorted(rules.items())),
            "base_allowlist": len(base_allow),
            "override_keep": len(overrides.get("allowlist", [])),
            "override_redact": len(overrides.get("redact_terms", [])),
        },
        "overrides": {
            "base_allowlist": list(base_allow),
            "keep": list(overrides.get("allowlist", [])),
            "redact_terms": list(overrides.get("redact_terms", [])),
            "redact_terms_count": len(overrides.get("redact_terms", [])),
        },
        "next_step": (
            f'bundlewright package "{Path(session_dir)}" --out support.bundle.zip'
            if ack is not None
            else f'bundlewright serve "{Path(session_dir)}"'
        ),
    }


def _md_code(value: str) -> str:
    return "`" + str(value).replace("`", "'").replace("|", "\\|").replace("\n", " ") + "`"


def _render_review_md(session: dict, ack: dict, included: list[dict], excluded: list[dict], manifest: dict) -> str:
    reviewer = str(ack["reviewer"]).replace("|", "\\|").replace("<", "&lt;").replace(">", "&gt;")
    lines = [
        f"# Support bundle review: {manifest['bundle']['name']}",
        "",
        f"- Reviewer: {reviewer}",
        f"- Acknowledged (UTC): {ack['acknowledged_at']}",
        f"- Session fingerprint: `{ack['session_fingerprint']}`",
        f"- Tool: bundlewright {__version__} ({WATERMARK})",
        f"- Included files: {len(included)}",
        f"- Excluded files: {len(excluded)}",
        f"- Redactions recorded: {manifest['totals']['redactions']}",
        "",
        "## Policy summary",
        "",
        f"- E-mail redaction: {'on' if manifest['policy_summary']['emails'] else 'off'}",
        f"- IPv4 redaction: {'on' if manifest['policy_summary']['ip_addresses'] else 'off'}",
        f"- Custom rule ids: {', '.join(manifest['policy_summary']['custom_rule_ids']) or 'none'}",
        f"- Allowlist literals (policy + review): {manifest['policy_summary']['allowlist_literals']}",
        f"- Reviewer redact-literal overrides: {manifest['policy_summary']['manual_redact_terms']}",
        "",
        "## Included files",
        "",
        "| Path | Bytes | Redactions | Classes | Notices |",
        "| --- | ---: | ---: | --- | --- |",
    ]
    for item in included:
        classes = ", ".join(f"{k}={v}" for k, v in item["redactions"].items()) or "-"
        notices = ", ".join(item["notices"]) or "-"
        lines.append(f"| {_md_code(item['path'])} | {item['size']} | {sum(item['redactions'].values())} | {classes} | {notices} |")
    lines.extend(["", "## Excluded files", ""])
    if excluded:
        for entry in excluded:
            lines.append(f"- {_md_code(entry['path'])} (excluded by reviewer)")
    else:
        lines.append("None.")
    lines.extend([
        "",
        "## Verify before sending",
        "",
        "1. Run `bundlewright verify <bundle>.zip --checksum <bundle>.zip.sha256`; the bundle carries",
        "   `manifest.json`, `checksums.sha256` and `redactions.jsonl` for offline checks.",
        "2. Check the destination and repository names. Manifest and file names are",
        "   not redacted; rename `as` values in the policy if a name leaks context.",
        "3. Open the archive and read the files once more before external sharing.",
        "",
        "## Limits",
        "",
        "Redaction is pattern- and policy-based, not anonymization. Unknown secrets,",
        "custom formats, images, encoded payloads, filenames and metadata outside the",
        "allowlist can still be sensitive. Review every file and verify the bundle.",
        "Original snapshots and the placeholder salt stay in the local review session",
        "and are not part of this bundle.",
        "",
    ])
    return "\n".join(lines)


def package_session(session_dir: str | Path, out_path: str | Path) -> dict:
    session = load_session(session_dir)
    ack = valid_ack(session_dir, session)
    included = sorted((e for e in session["files"] if e["decision"] == "include"), key=lambda e: e["path"])
    excluded = sorted((e for e in session["files"] if e["decision"] == "exclude"), key=lambda e: e["path"])
    if not included:
        raise SessionError("no files are included in the bundle; include at least one file in the workbench")
    member_data: dict[str, bytes] = {}
    manifest_files = []
    redaction_lines: list[str] = []
    for entry in included:
        data = entry["redacted_text"].encode("utf-8")
        if _sha256(data) != entry["redacted_sha256"]:
            raise SessionError(f"session content hash mismatch for {entry['path']}")
        if len(data) != entry["redacted_size"]:
            raise SessionError(f"session content size mismatch for {entry['path']}")
        member_data[entry["path"]] = data
        manifest_files.append({
            "path": entry["path"],
            "sha256": entry["redacted_sha256"],
            "size": entry["redacted_size"],
            "redactions": dict(sorted(entry["classes"].items())),
            "rules": dict(sorted(entry["rules"].items())),
            "notices": list(entry["notices"]),
        })
        for finding in entry["findings"]:
            redaction_lines.append(json.dumps({
                "file": entry["path"],
                "rule": finding["rule"],
                "class": finding["class"],
                "placeholder": finding["placeholder"],
                "location": finding["location"],
            }, sort_keys=True, separators=(",", ":"), ensure_ascii=False))
    final_allowlist = list(session["policy"]["redaction"].get("allowlist", [])) + list(session["overrides"].get("allowlist", []))
    summary = policy_rule_summary(session["policy"])
    summary["allowlist_literals"] = len(final_allowlist)
    summary["allowlist_hashes"] = allowlist_hashes(final_allowlist)
    summary["manual_redact_terms"] = len(session["overrides"].get("redact_terms", []))
    total_redactions = sum(sum(f["redactions"].values()) for f in manifest_files)
    manifest = {
        "schema_version": 1,
        "tool": "bundlewright",
        "tool_version": __version__,
        "watermark": WATERMARK,
        "bundle": {"name": session["bundle"]["name"], "description": session["bundle"].get("description", "")},
        "review": {
            "reviewer": ack["reviewer"],
            "acknowledged_at": ack["acknowledged_at"],
            "session_fingerprint": ack["session_fingerprint"],
            "excluded_files": [entry["path"] for entry in excluded],
        },
        "policy_summary": summary,
        "files": manifest_files,
        "skipped": [{"path": entry["path"], "reason": "excluded by reviewer"} for entry in excluded],
        "totals": {
            "files": len(manifest_files),
            "bytes": sum(item["size"] for item in manifest_files),
            "redactions": total_redactions,
        },
    }
    manifest_bytes = (json.dumps(manifest, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    redactions_bytes = ("\n".join(redaction_lines) + ("\n" if redaction_lines else "")).encode("utf-8")
    review_bytes = _render_review_md(session, ack, manifest_files, excluded, manifest).encode("utf-8")
    member_data["manifest.json"] = manifest_bytes
    member_data["redactions.jsonl"] = redactions_bytes
    member_data["REVIEW.md"] = review_bytes
    checksum_lines = [
        f"{_sha256(member_data[name])}  {name}\n"
        for name in sorted(member_data)
    ]
    member_data["checksums.sha256"] = "".join(checksum_lines).encode("utf-8")

    out = Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{out.name}.", dir=str(out.parent))
    os.close(fd)
    try:
        with zipfile.ZipFile(tmp_name, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
            for name in sorted(member_data):
                info = zipfile.ZipInfo(name, date_time=FIXED_ZIP_TIME)
                info.compress_type = zipfile.ZIP_DEFLATED
                info.create_system = 3
                info.external_attr = 0o100644 << 16
                zf.writestr(info, member_data[name])
        zip_bytes = Path(tmp_name).read_bytes()
        os.replace(tmp_name, out)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    digest = _sha256(zip_bytes)
    sidecar = out.with_name(out.name + ".sha256")
    _atomic_write_text(sidecar, f"{digest}  {out.name}\n")
    return {
        "ok": True,
        "watermark": WATERMARK,
        "tool_version": __version__,
        "bundle": str(out),
        "sha256": digest,
        "size": len(zip_bytes),
        "sidecar": str(sidecar),
        "files": len(included),
        "excluded": [entry["path"] for entry in excluded],
        "redactions": total_redactions,
        "reviewer": ack["reviewer"],
        "acknowledged_at": ack["acknowledged_at"],
        "fingerprint": session["fingerprint"],
        "manifest_files": manifest_files,
    }
