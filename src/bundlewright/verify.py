"""Offline bundle verification without extraction."""

from __future__ import annotations

import hashlib
import io
import json
import re
import stat
import zipfile
import zlib
from collections import Counter
from pathlib import Path

from . import WATERMARK, __version__
from .redactor import PLACEHOLDER_RE, scan_residual

MAX_BUNDLE_BYTES = 256 * 1024 * 1024
MAX_UNCOMPRESSED_BYTES = 64 * 1024 * 1024
MAX_MEMBER_BYTES = 32 * 1024 * 1024
MAX_MEMBERS = 5000
_SHA_RE = re.compile(r"^[0-9a-f]{64}$")
_CHECKSUM_LINE_RE = re.compile(r"^([0-9a-fA-F]{64})  (.+)$")


class VerifyIOError(Exception):
    """Bundle or checksum file cannot be read (usage/IO error, exit code 2)."""


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _safe_member_name(name: str) -> bool:
    if not isinstance(name, str) or not name or len(name) > 500:
        return False
    if "\x00" in name or "\\" in name or name.startswith("/"):
        return False
    if re.match(r"^[A-Za-z]:", name):
        return False
    if any(ord(ch) < 32 for ch in name):
        return False
    trimmed = name[:-1] if name.endswith("/") else name
    parts = trimmed.split("/")
    if not parts or any(part in ("", ".", "..") for part in parts):
        return False
    return True


def _int_dict(value) -> bool:
    if not isinstance(value, dict):
        return False
    return all(isinstance(k, str) and isinstance(v, int) and not isinstance(v, bool) and v >= 0 for k, v in value.items())


def verify_bundle(bundle_path: str | Path, checksum_path: str | Path | None = None) -> dict:
    path = Path(bundle_path)
    try:
        stat_result = path.stat()
    except OSError as exc:
        raise VerifyIOError(f"cannot read bundle: {path}") from exc
    if not path.is_file():
        raise VerifyIOError(f"bundle is not a regular file: {path}")
    if stat_result.st_size > MAX_BUNDLE_BYTES:
        raise VerifyIOError(f"bundle is too large to verify in memory (limit {MAX_BUNDLE_BYTES} bytes)")
    try:
        zip_bytes = path.read_bytes()
    except OSError as exc:
        raise VerifyIOError(f"cannot read bundle: {path}") from exc

    digest = _sha256(zip_bytes)
    violations: list[dict] = []

    def add(code: str, member: str | None = None, detail: str | None = None, **extra) -> None:
        item = {"code": code}
        if member is not None:
            item["member"] = member[:500]
        if detail is not None:
            item["detail"] = detail[:500]
        item.update(extra)
        violations.append(item)

    report: dict = {
        "watermark": WATERMARK,
        "tool_version": __version__,
        "bundle": str(path),
        "sha256": digest,
        "size": len(zip_bytes),
        "ok": False,
        "checks": {},
        "sender_digest": {"status": "not_provided"},
        "violations": violations,
        "summary": {},
    }

    if checksum_path is not None:
        cpath = Path(checksum_path)
        try:
            ctext = cpath.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            raise VerifyIOError(f"cannot read checksum file: {cpath}") from exc
        parts = ctext.strip().split()
        if not parts or not re.fullmatch(r"[0-9a-fA-F]{64}", parts[0]):
            add("sender_digest_invalid", detail="checksum file must start with a 64-hex SHA-256 digest")
            report["sender_digest"] = {"status": "invalid"}
        elif parts[0].lower() != digest:
            add("sender_digest_mismatch", detail="sidecar digest does not match the bundle bytes")
            report["sender_digest"] = {"status": "mismatch", "expected": parts[0].lower(), "actual": digest}
        else:
            report["sender_digest"] = {"status": "matched", "expected": parts[0].lower(), "actual": digest}

    member_bytes: dict[str, bytes] = {}
    actual_names: list[str] = []
    manifest = None
    manifest_ok = False
    declared_paths: list[str] = []
    declared_entries: list[dict] = []
    redaction_counts_class: Counter = Counter()
    redaction_counts_rule: Counter = Counter()
    redaction_placeholders: dict[str, set[str]] = {}
    redactions_parse_ok = False
    checksums_parsed = False
    listed_digests: dict[str, str] = {}
    residual_results: list[dict] = []

    try:
        zf = zipfile.ZipFile(io.BytesIO(zip_bytes), "r")
    except (zipfile.BadZipFile, OSError, ValueError):
        add("invalid_zip", detail="file is not a readable zip archive")
        report["checks"] = {key: "not_checked" for key in ("manifest", "member_set", "hashes", "redaction_records", "residual_scan", "checksums")}
        report["checks"]["path_safety"] = "failed"
        return report

    with zf:
        infos = zf.infolist()
        if len(infos) > MAX_MEMBERS:
            add("too_many_members", detail=f"archive has {len(infos)} members; limit is {MAX_MEMBERS}")
        seen_names: set[str] = set()
        total_declared = 0
        cap_hit = False
        read_budget = 0
        safe_unique_infos = []
        for info in infos:
            name = info.filename
            actual_names.append(name)
            if name in seen_names:
                add("duplicate_member", member=name, detail="duplicate archive member name")
                continue
            seen_names.add(name)
            if not _safe_member_name(name):
                add("unsafe_path", member=name, detail="absolute path, traversal segment, backslash or control character")
                continue
            mode = (info.external_attr >> 16) & 0xFFFF
            file_type = stat.S_IFMT(mode)
            if file_type == stat.S_IFLNK:
                add("symlink_member", member=name, detail="archive member is a symbolic link")
                continue
            if info.is_dir():
                add("unexpected_directory", member=name, detail="directory entries are not used by bundlewright bundles")
                continue
            if file_type not in (0, stat.S_IFREG):
                add("special_member", member=name, detail="archive member is not a regular file")
                continue
            if info.flag_bits & 0x1:
                add("encrypted_member", member=name, detail="encrypted archive members are not supported")
                continue
            total_declared += info.file_size
            if info.file_size > MAX_MEMBER_BYTES:
                add("member_too_large", member=name, detail=f"declared size {info.file_size} exceeds {MAX_MEMBER_BYTES} bytes")
                continue
            if read_budget + info.file_size > MAX_UNCOMPRESSED_BYTES:
                if not cap_hit:
                    add("bundle_too_large", member=name, detail=f"declared uncompressed content exceeds {MAX_UNCOMPRESSED_BYTES} bytes")
                    cap_hit = True
                continue
            read_budget += info.file_size
            safe_unique_infos.append(info)
        if len(infos) > MAX_MEMBERS:
            safe_unique_infos = []
        for info in safe_unique_infos:
            try:
                data = zf.read(info)
            except (zipfile.BadZipFile, RuntimeError, OSError, zlib.error, EOFError):
                add("corrupt_member", member=info.filename, detail="member cannot be read or failed its CRC check")
                continue
            # Re-check actual size after decompression.
            if len(data) > MAX_MEMBER_BYTES:
                add("member_too_large", member=info.filename, detail="decompressed member exceeds the verifier limit")
                continue
            member_bytes[info.filename] = data

    # ---- manifest --------------------------------------------------------
    manifest_raw = member_bytes.get("manifest.json")
    if manifest_raw is None:
        if not any(v["code"] == "corrupt_member" and v.get("member") == "manifest.json" for v in violations):
            add("manifest_invalid", member="manifest.json", detail="manifest.json is missing")
    else:
        try:
            manifest = json.loads(manifest_raw.decode("utf-8"))
            if not isinstance(manifest, dict) or manifest.get("schema_version") != 1:
                raise ValueError("schema_version must be 1")
            if not isinstance(manifest.get("bundle"), dict) or not isinstance(manifest["bundle"].get("name"), str):
                raise ValueError("bundle.name missing")
            if not isinstance(manifest.get("review"), dict) or not isinstance(manifest["review"].get("reviewer"), str):
                raise ValueError("review.reviewer missing")
            if not isinstance(manifest.get("files"), list):
                raise ValueError("files must be an array")
            if not isinstance(manifest.get("totals"), dict):
                raise ValueError("totals missing")
            manifest_ok = True
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            add("manifest_invalid", member="manifest.json", detail=f"malformed manifest: {exc}")

    if manifest is not None and not manifest_ok:
        manifest = None

    if manifest_ok and manifest is not None:
        seen_declared: set[str] = set()
        for index, item in enumerate(manifest["files"]):
            if not isinstance(item, dict) or not isinstance(item.get("path"), str):
                add("manifest_invalid", detail=f"files[{index}] is malformed")
                manifest_ok = False
                continue
            member = item["path"]
            if member in seen_declared:
                add("manifest_invalid", detail=f"duplicate manifest path: {member}")
                manifest_ok = False
                continue
            seen_declared.add(member)
            declared_paths.append(member)
            declared_entries.append(item)
            if (not _safe_member_name(member) or not member.startswith("files/") or member == "files/"
                    or member in ("manifest.json", "REVIEW.md", "redactions.jsonl", "checksums.sha256")):
                add("unsafe_manifest_path", member=member, detail="manifest file path must be a safe path under files/")
            if not isinstance(item.get("sha256"), str) or not re.fullmatch(r"[0-9a-f]{64}", item.get("sha256", "")):
                add("manifest_invalid", member=member, detail="invalid sha256 field")
            if not isinstance(item.get("size"), int) or isinstance(item.get("size"), bool) or item.get("size", -1) < 0:
                add("manifest_invalid", member=member, detail="invalid size field")
            if not _int_dict(item.get("redactions")):
                add("manifest_invalid", member=member, detail="invalid redactions map")
            if not _int_dict(item.get("rules")):
                add("manifest_invalid", member=member, detail="invalid rules map")
            if not isinstance(item.get("notices", []), list):
                add("manifest_invalid", member=member, detail="notices must be an array")
        if not declared_entries:
            add("manifest_invalid", detail="manifest declares no files")
            manifest_ok = False

        # totals consistency
        try:
            file_total = sum(item.get("size", 0) for item in declared_entries if isinstance(item.get("size"), int))
            redaction_total = sum(sum(item.get("redactions", {}).values()) for item in declared_entries if isinstance(item.get("redactions"), dict) and _int_dict(item.get("redactions")))
            totals = manifest["totals"]
            if totals.get("files") != len(declared_entries) or totals.get("bytes") != file_total or totals.get("redactions") != redaction_total:
                add("totals_mismatch", detail="manifest totals do not match its file entries")
        except (TypeError, ValueError):
            add("totals_mismatch", detail="manifest totals are malformed")

        # member set equality
        expected = {"manifest.json", "REVIEW.md", "redactions.jsonl", "checksums.sha256"} | set(declared_paths)
        actual_set = set(actual_names)
        for name in sorted(actual_set - expected):
            add("undeclared_member", member=name, detail="archive member is not declared in the manifest")
        for name in sorted(expected - actual_set):
            add("missing_member", member=name, detail="declared member is absent from the archive")

        if not member_bytes.get("REVIEW.md"):
            add("review_missing_or_empty", member="REVIEW.md", detail="human review summary is missing or empty")

        # ---- redactions.jsonl ------------------------------------------
        raw_redactions = member_bytes.get("redactions.jsonl")
        if raw_redactions is None:
            if "redactions.jsonl" in actual_set:
                add("redactions_invalid", member="redactions.jsonl", detail="redactions.jsonl cannot be read")
        else:
            redactions_parse_ok = True
            try:
                red_text = raw_redactions.decode("utf-8")
            except UnicodeDecodeError:
                add("redactions_invalid", member="redactions.jsonl", detail="redactions.jsonl is not UTF-8")
                red_text = ""
                redactions_parse_ok = False
            declared_set = set(declared_paths)
            for line_no, line in enumerate(red_text.splitlines(), 1):
                if not line.strip():
                    continue
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError:
                    add("redactions_invalid", member="redactions.jsonl", detail=f"invalid JSON on line {line_no}")
                    redactions_parse_ok = False
                    continue
                if (not isinstance(rec, dict) or not all(isinstance(rec.get(k), str) and rec.get(k) for k in ("file", "rule", "class", "placeholder", "location"))
                        or not isinstance(rec.get("file"), str)):
                    add("redactions_invalid", member="redactions.jsonl", detail=f"malformed record on line {line_no}")
                    redactions_parse_ok = False
                    continue
                if rec["file"] not in declared_set:
                    add("redaction_unknown_file", member="redactions.jsonl", detail=f"line {line_no} references an undeclared file")
                if not PLACEHOLDER_RE.fullmatch(rec["placeholder"]):
                    add("invalid_placeholder", member=rec["file"], detail=f"line {line_no} has a malformed placeholder")
                redaction_counts_class[(rec["file"], rec["class"])] += 1
                redaction_counts_rule[(rec["file"], rec["rule"])] += 1
                redaction_placeholders.setdefault(rec["file"], set()).add(rec["placeholder"])

        # ---- per-file checks -------------------------------------------
        ps = manifest.get("policy_summary") if isinstance(manifest.get("policy_summary"), dict) else {}
        emails = ps.get("emails", True)
        ip_addresses = ps.get("ip_addresses", False)
        if not isinstance(emails, bool) or not isinstance(ip_addresses, bool):
            add("manifest_invalid", detail="policy_summary flags must be booleans")
            emails, ip_addresses = True, False
        allow_hashes_list = ps.get("allowlist_hashes", [])
        allow_hashes: set[str] = set()
        if isinstance(allow_hashes_list, list) and all(isinstance(h, str) and _SHA_RE.fullmatch(h) for h in allow_hashes_list):
            allow_hashes = set(allow_hashes_list)
        else:
            add("manifest_invalid", detail="policy_summary.allowlist_hashes is malformed")
        if manifest_ok:
            for item in declared_entries:
                member = item["path"]
                if not _safe_member_name(member) or not member.startswith("files/"):
                    continue
                data = member_bytes.get(member)
                if data is None:
                    # missing/corrupt already recorded
                    continue
                if item.get("sha256") != _sha256(data):
                    add("hash_mismatch", member=member, detail="member SHA-256 does not match the manifest")
                if item.get("size") != len(data):
                    add("size_mismatch", member=member, detail="member size does not match the manifest")
                try:
                    text = data.decode("utf-8")
                except UnicodeDecodeError:
                    add("not_utf8", member=member, detail="redacted member is not valid UTF-8 text")
                    continue
                # manifest redaction counts vs redactions.jsonl
                manifest_classes = item.get("redactions") if _int_dict(item.get("redactions")) else {}
                manifest_rules = item.get("rules") if _int_dict(item.get("rules")) else {}
                if redactions_parse_ok:
                    recorded_classes = {cls: n for (f, cls), n in redaction_counts_class.items() if f == member}
                    recorded_rules = {rule: n for (f, rule), n in redaction_counts_rule.items() if f == member}
                    if dict(manifest_classes) != recorded_classes or dict(manifest_rules) != recorded_rules:
                        add("redaction_count_mismatch", member=member, detail="manifest counts differ from redactions.jsonl")
                    listed_placeholders = redaction_placeholders.get(member, set())
                    used_placeholders = set(PLACEHOLDER_RE.findall(text))
                    if used_placeholders - listed_placeholders:
                        add("unrecorded_placeholder", member=member, detail=f"{len(used_placeholders - listed_placeholders)} placeholder(s) in output have no redaction record")
                residuals = scan_residual(text, emails=emails, ip_addresses=ip_addresses, allowlist_hashes_=allow_hashes)
                for residual in residuals[:25]:
                    add("residual_pattern", member=member, rule=residual["rule"], cls=residual["class"], detail=f"line {residual['line']}")
                    residual_results.append({"member": member, "rule": residual["rule"], "class": residual["class"], "line": residual["line"]})
                if len(residuals) > 25:
                    add("residual_truncated", member=member, detail=f"{len(residuals) - 25} more residual match(es) not listed")

        # ---- checksums.sha256 -----------------------------------------
        raw_checksums = member_bytes.get("checksums.sha256")
        if raw_checksums is None:
            if "checksums.sha256" in actual_set:
                add("checksums_invalid", member="checksums.sha256", detail="checksums.sha256 cannot be read")
        else:
            try:
                checksum_text = raw_checksums.decode("utf-8")
            except UnicodeDecodeError:
                add("checksums_invalid", member="checksums.sha256", detail="checksums.sha256 is not UTF-8")
                checksum_text = ""
            checksums_parsed = True
            for line_no, line in enumerate(checksum_text.splitlines(), 1):
                if not line.strip():
                    continue
                m = _CHECKSUM_LINE_RE.match(line)
                if not m:
                    add("checksums_invalid", member="checksums.sha256", detail=f"malformed line {line_no}")
                    checksums_parsed = False
                    continue
                listed_path = m.group(2)
                if listed_path in listed_digests:
                    add("checksums_invalid", member="checksums.sha256", detail=f"duplicate path on line {line_no}")
                    checksums_parsed = False
                    continue
                listed_digests[listed_path] = m.group(1).lower()
            expected_checksummed = {"manifest.json", "REVIEW.md", "redactions.jsonl"} | set(declared_paths)
            if set(listed_digests) != expected_checksummed:
                add("checksums_member_set", member="checksums.sha256", detail="checksums.sha256 does not list exactly the bundle members other than itself")
            for listed_path, listed_digest in listed_digests.items():
                data = member_bytes.get(listed_path)
                if data is not None and _sha256(data) != listed_digest:
                    add("checksums_mismatch", member=listed_path, detail="checksums.sha256 digest does not match the member")

        report["summary"] = {
            "bundle_name": manifest["bundle"].get("name"),
            "reviewer": manifest["review"].get("reviewer"),
            "acknowledged_at": manifest["review"].get("acknowledged_at"),
            "files": len(declared_entries),
            "bytes": manifest.get("totals", {}).get("bytes"),
            "redactions": manifest.get("totals", {}).get("redactions"),
            "residual_matches": len(residual_results),
        }
    else:
        report["summary"] = {}

    def check(codes: set[str], *, checked: bool = True) -> str:
        if not checked:
            return "not_checked"
        return "failed" if any(v["code"] in codes for v in violations) else "passed"

    report["checks"] = {
        "manifest": "passed" if manifest_ok else "failed",
        "member_set": check({"undeclared_member", "missing_member", "unexpected_directory", "unsafe_manifest_path"}, checked=manifest_ok),
        "hashes": check({"hash_mismatch", "size_mismatch", "not_utf8", "corrupt_member", "member_too_large", "bundle_too_large"}, checked=manifest_ok),
        "redaction_records": check({"redactions_invalid", "redaction_unknown_file", "redaction_count_mismatch", "unrecorded_placeholder", "invalid_placeholder"}, checked=manifest_ok),
        "residual_scan": check({"residual_pattern", "residual_truncated"}, checked=manifest_ok),
        "checksums": check({"checksums_invalid", "checksums_mismatch", "checksums_member_set", "review_missing_or_empty"}, checked=checksums_parsed and manifest_ok),
        "path_safety": check({
            "invalid_zip", "unsafe_path", "symlink_member", "special_member", "encrypted_member",
            "duplicate_member", "too_many_members", "unexpected_directory",
        }),
        "sender_digest": report["sender_digest"]["status"],
    }
    report["ok"] = not violations
    return report
