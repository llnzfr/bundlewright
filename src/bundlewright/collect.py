"""Fail-closed allowlist collection into a local review session."""

from __future__ import annotations

import hashlib
import json
import os
import stat
from pathlib import Path

from . import WATERMARK, __version__
from .policy import canonical_digest, load_policy, plan_policy, system_metadata
from .redactor import Placeholders, RedactionError, Redactor, redact_environment_json
from .session import SCHEMA_VERSION, build_entry, compute_fingerprint, save_session, utc_now


class CollectError(Exception):
    """Collection failed closed."""

    def __init__(self, message: str, problems: list[dict] | None = None):
        super().__init__(message)
        self.problems = problems or []


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def build_session(policy_path: str | Path, *, environ: dict | None = None) -> dict:
    plan = plan_policy(policy_path, environ=environ)
    if not plan["ok"]:
        details = "; ".join(f"{p['code']}: {p.get('source') or p.get('message')}" for p in plan["errors"])
        raise CollectError(f"policy cannot be collected: {details}", plan["errors"])
    policy = load_policy(policy_path)
    policy_dir = Path(policy_path).expanduser().resolve().parent
    env = os.environ if environ is None else environ
    max_file = policy["bundle"]["max_file_bytes"]
    max_total = policy["bundle"]["max_total_bytes"]
    placeholders = Placeholders()
    redactor = Redactor(policy, placeholders=placeholders)
    entries: list[dict] = []
    total_bytes = 0
    problems: list[dict] = []

    for entry in policy["files"]:
        source = entry["source"]
        dest = entry["as"]
        candidate = policy_dir / source
        try:
            st = os.lstat(candidate)
        except OSError as exc:
            problems.append({"code": "unreadable", "source": source, "message": str(exc)})
            continue
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            problems.append({"code": "not_regular_file", "source": source, "message": "source changed type before collection"})
            continue
        if st.st_size > max_file:
            problems.append({"code": "file_too_large", "source": source, "message": "file exceeds max_file_bytes"})
            continue
        try:
            with open(candidate, "rb") as fh:
                raw = fh.read(max_file + 1)
        except OSError as exc:
            problems.append({"code": "unreadable", "source": source, "message": str(exc)})
            continue
        if len(raw) > max_file:
            problems.append({"code": "file_too_large", "source": source, "message": "file grew beyond max_file_bytes during collection"})
            continue
        total_bytes += len(raw)
        if total_bytes > max_total:
            problems.append({"code": "total_too_large", "source": source, "message": "selected files exceed max_total_bytes"})
            break
        if b"\x00" in raw:
            problems.append({"code": "binary_file", "source": source, "message": "file contains NUL bytes; only UTF-8 text files can be collected"})
            continue
        try:
            text = raw.decode("utf-8-sig")
        except UnicodeDecodeError:
            problems.append({"code": "invalid_utf8", "source": source, "message": "file is not valid UTF-8 text"})
            continue
        try:
            redacted, findings, notices = redactor.redact_file(text, dest)
        except RedactionError as exc:
            problems.append({"code": "redaction_error", "source": source, "message": str(exc)})
            continue
        entries.append(build_entry(
            kind="file",
            path=f"files/{dest}",
            dest=dest,
            source=source,
            original_text=text,
            redacted_text=redacted,
            findings=findings,
            notices=notices,
            original_bytes=raw,
        ))

    if problems:
        raise CollectError("collection failed closed; no session was written", problems)

    if policy["environment"]:
        raw_env = {}
        for name in policy["environment"]:
            raw_env[name] = env[name] if name in env else "<UNSET>"
        original_text = json.dumps(raw_env, indent=2, ensure_ascii=False) + "\n"
        try:
            redacted, findings = redact_environment_json(original_text, redactor)
        except RedactionError as exc:
            raise CollectError(f"environment redaction failed: {exc}") from exc
        entries.append(build_entry(
            kind="environment",
            path="files/environment.json",
            dest="environment.json",
            source="(process environment)",
            original_text=original_text,
            redacted_text=redacted,
            findings=findings,
            notices=["environment values come from the process that ran 'stage'"],
        ))

    if policy["system"]:
        meta = system_metadata()
        original_text = json.dumps(meta, indent=2, ensure_ascii=False) + "\n"
        redacted, findings, notices = redactor.redact_file(original_text, "system.json")
        entries.append(build_entry(
            kind="system",
            path="files/system.json",
            dest="system.json",
            source="(runtime metadata)",
            original_text=original_text,
            redacted_text=redacted,
            findings=findings,
            notices=notices,
        ))

    if not entries:
        raise CollectError("policy selected no inputs")

    session = {
        "schema_version": SCHEMA_VERSION,
        "tool": "bundlewright",
        "tool_version": __version__,
        "watermark": WATERMARK,
        "bundle": policy["bundle"],
        "policy": policy,
        "policy_digest": canonical_digest(policy),
        "salt": placeholders.salt.hex(),
        "created_at": utc_now(),
        "state_version": 1,
        "files": entries,
        "overrides": {"allowlist": [], "redact_terms": []},
        "skipped": [],
        "fingerprint": "",
    }
    session["fingerprint"] = compute_fingerprint(session)
    return session


def stage_policy(policy_path: str | Path, session_dir: str | Path, *, environ: dict | None = None) -> dict:
    directory = Path(session_dir)
    if directory.exists():
        if not directory.is_dir():
            raise CollectError(f"session path exists and is not a directory: {directory}")
        if any(directory.iterdir()):
            raise CollectError(f"session directory is not empty; choose a new directory: {directory}")
    session = build_session(policy_path, environ=environ)
    save_session(directory, session)
    return session
