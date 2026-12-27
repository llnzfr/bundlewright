"""Policy schema, validation and metadata-only collection planning."""

from __future__ import annotations

import hashlib
import json
import os
import platform
import re
import stat
from pathlib import Path

from . import WATERMARK, __version__

DEFAULT_MAX_FILE = 1024 * 1024
DEFAULT_MAX_TOTAL = 5 * 1024 * 1024
MAX_CUSTOM_RULES = 50
MAX_ALLOWLIST = 200
_CUSTOM_ID_RE = re.compile(r"^[a-z][a-z0-9_.-]{1,39}$")
_CLASS_RE = re.compile(r"^[a-z][a-z0-9_.-]{0,47}$")
_ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
SENSITIVE_NAME_RE = re.compile(
    r"(?i)(?:^|[._-])(?:secret|secrets|token|tokens|password|passwd|pwd|pass|api[_-]?key|apikey|"
    r"access[_-]?key|private[_-]?key|signing[_-]?key|credential|credentials|auth|authorization|cookie|session|"
    r"sessionid|client[_-]?secret|signature)(?:$|[._-])"
    r"|(?:^|[._-])(?:secret|token|password|passwd|pass|api[_-]?key|credential|authorization|cookie|session|private[_-]?key|signing[_-]?key)$"
)
_NESTED_QUANTIFIER_RE = re.compile(r"\([^()]*[+*][^()]*\)\s*(?:[+*]|\{\d*,?\d*\})")


class PolicyError(ValueError):
    """Invalid policy document (usage error, exit code 2)."""


def canonical_digest(value) -> str:
    blob = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()


def _is_int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _safe_relative(value: str, label: str, *, allow_subdirs: bool = True) -> str:
    if not isinstance(value, str) or not value:
        raise PolicyError(f"{label} must be a non-empty string")
    if len(value) > 240:
        raise PolicyError(f"{label} is too long (max 240 characters)")
    if "\x00" in value or any(ord(ch) < 32 for ch in value):
        raise PolicyError(f"{label} contains control characters")
    if "\\" in value:
        raise PolicyError(f"{label} must use '/' separators, not backslashes")
    if value.startswith("/") or re.match(r"^[A-Za-z]:", value):
        raise PolicyError(f"{label} must be relative to the policy directory")
    if value.endswith("/"):
        raise PolicyError(f"{label} must name a file, not a directory")
    parts = value.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise PolicyError(f"{label} contains an empty, '.' or '..' path segment")
    if not allow_subdirs and len(parts) != 1:
        raise PolicyError(f"{label} must not contain subdirectories")
    return value


def normalize_policy(data) -> dict:
    if not isinstance(data, dict):
        raise PolicyError("policy must be a JSON object")
    allowed_top = {"schema_version", "bundle", "files", "environment", "system", "redaction"}
    unknown = sorted(set(data) - allowed_top)
    if unknown:
        raise PolicyError(f"unknown policy field(s): {', '.join(unknown)}")
    if data.get("schema_version") != 1 or isinstance(data.get("schema_version"), bool):
        raise PolicyError("schema_version must be 1")

    bundle_raw = data.get("bundle")
    if not isinstance(bundle_raw, dict):
        raise PolicyError("bundle must be an object")
    allowed_bundle = {"name", "description", "max_file_bytes", "max_total_bytes"}
    unknown = sorted(set(bundle_raw) - allowed_bundle)
    if unknown:
        raise PolicyError(f"unknown bundle field(s): {', '.join(unknown)}")
    name = bundle_raw.get("name")
    if not isinstance(name, str) or not name.strip() or len(name) > 80:
        raise PolicyError("bundle.name must be a non-empty string (max 80 characters)")
    if any(ord(ch) < 32 for ch in name):
        raise PolicyError("bundle.name contains control characters")
    description = bundle_raw.get("description", "")
    if not isinstance(description, str) or len(description) > 500:
        raise PolicyError("bundle.description must be a string (max 500 characters)")
    max_file = bundle_raw.get("max_file_bytes", DEFAULT_MAX_FILE)
    max_total = bundle_raw.get("max_total_bytes", DEFAULT_MAX_TOTAL)
    if not _is_int(max_file) or max_file <= 0:
        raise PolicyError("bundle.max_file_bytes must be a positive integer")
    if not _is_int(max_total) or max_total <= 0:
        raise PolicyError("bundle.max_total_bytes must be a positive integer")
    if max_file > max_total:
        raise PolicyError("bundle.max_file_bytes cannot exceed bundle.max_total_bytes")
    if max_total > 512 * 1024 * 1024:
        raise PolicyError("bundle.max_total_bytes is capped at 512 MiB")

    files_raw = data.get("files", [])
    if not isinstance(files_raw, list):
        raise PolicyError("files must be an array")
    files: list[dict] = []
    seen_sources: set[str] = set()
    seen_destinations: set[str] = set()
    for index, item in enumerate(files_raw):
        if not isinstance(item, dict):
            raise PolicyError(f"files[{index}] must be an object")
        unknown = sorted(set(item) - {"source", "as"})
        if unknown:
            raise PolicyError(f"files[{index}] has unknown field(s): {', '.join(unknown)}")
        source = _safe_relative(item.get("source"), f"files[{index}].source")
        dest = item.get("as", source)
        dest = _safe_relative(dest, f"files[{index}].as")
        if dest.lower() in ("environment.json", "system.json"):
            raise PolicyError(f"files entry cannot use the reserved destination '{dest}' (use environment/system policy fields)")
        if source in seen_sources:
            raise PolicyError(f"duplicate source file: {source}")
        if dest in seen_destinations:
            raise PolicyError(f"duplicate destination path: {dest}")
        seen_sources.add(source)
        seen_destinations.add(dest)
        files.append({"source": source, "as": dest})

    env_raw = data.get("environment", [])
    if not isinstance(env_raw, list):
        raise PolicyError("environment must be an array of environment variable names")
    environment: list[str] = []
    for index, env_name in enumerate(env_raw):
        if not isinstance(env_name, str) or not _ENV_NAME_RE.match(env_name):
            raise PolicyError(f"environment[{index}] is not a valid environment variable name")
        if env_name in environment:
            raise PolicyError(f"duplicate environment variable name: {env_name}")
        environment.append(env_name)
    if len(environment) > 50:
        raise PolicyError("environment may list at most 50 variables")

    system = data.get("system", False)
    if not isinstance(system, bool):
        raise PolicyError("system must be true or false")

    redaction_raw = data.get("redaction", {})
    if not isinstance(redaction_raw, dict):
        raise PolicyError("redaction must be an object")
    allowed_redaction = {"emails", "ip_addresses", "custom", "allowlist"}
    unknown = sorted(set(redaction_raw) - allowed_redaction)
    if unknown:
        raise PolicyError(f"unknown redaction field(s): {', '.join(unknown)}")
    emails = redaction_raw.get("emails", True)
    ip_addresses = redaction_raw.get("ip_addresses", False)
    if not isinstance(emails, bool):
        raise PolicyError("redaction.emails must be true or false")
    if not isinstance(ip_addresses, bool):
        raise PolicyError("redaction.ip_addresses must be true or false")
    custom_raw = redaction_raw.get("custom", [])
    if not isinstance(custom_raw, list):
        raise PolicyError("redaction.custom must be an array")
    if len(custom_raw) > MAX_CUSTOM_RULES:
        raise PolicyError(f"redaction.custom may contain at most {MAX_CUSTOM_RULES} rules")
    custom: list[dict] = []
    seen_ids: set[str] = set()
    for index, rule in enumerate(custom_raw):
        if not isinstance(rule, dict):
            raise PolicyError(f"redaction.custom[{index}] must be an object")
        unknown = sorted(set(rule) - {"id", "pattern", "class"})
        if unknown:
            raise PolicyError(f"redaction.custom[{index}] has unknown field(s): {', '.join(unknown)}")
        rule_id = rule.get("id")
        if not isinstance(rule_id, str) or not _CUSTOM_ID_RE.match(rule_id):
            raise PolicyError(f"redaction.custom[{index}].id must match {_CUSTOM_ID_RE.pattern}")
        if rule_id in seen_ids:
            raise PolicyError(f"duplicate custom rule id: {rule_id}")
        pattern = rule.get("pattern")
        if not isinstance(pattern, str) or not pattern or len(pattern) > 200:
            raise PolicyError(f"redaction.custom[{index}].pattern must be a non-empty string (max 200 characters)")
        if "\x00" in pattern or "\n" in pattern:
            raise PolicyError(f"redaction.custom[{index}].pattern cannot contain NUL or newlines")
        if _NESTED_QUANTIFIER_RE.search(pattern):
            raise PolicyError(f"redaction.custom[{index}].pattern looks vulnerable to catastrophic backtracking (nested quantifier)")
        try:
            compiled = re.compile(pattern)
        except re.error as exc:
            raise PolicyError(f"redaction.custom[{index}].pattern does not compile: {exc}") from exc
        if compiled.match("") is not None:
            raise PolicyError(f"redaction.custom[{index}].pattern must not match the empty string")
        cls = rule.get("class", f"custom.{rule_id}")
        if not isinstance(cls, str) or not _CLASS_RE.match(cls):
            raise PolicyError(f"redaction.custom[{index}].class must match {_CLASS_RE.pattern}")
        seen_ids.add(rule_id)
        custom.append({"id": rule_id, "pattern": pattern, "class": cls})
    allow_raw = redaction_raw.get("allowlist", [])
    if not isinstance(allow_raw, list):
        raise PolicyError("redaction.allowlist must be an array of literal strings")
    if len(allow_raw) > MAX_ALLOWLIST:
        raise PolicyError(f"redaction.allowlist may contain at most {MAX_ALLOWLIST} literals")
    allowlist: list[str] = []
    for index, literal in enumerate(allow_raw):
        if not isinstance(literal, str) or not literal or len(literal) > 256:
            raise PolicyError(f"redaction.allowlist[{index}] must be a non-empty string (max 256 characters)")
        if any(ord(ch) < 32 for ch in literal):
            raise PolicyError(f"redaction.allowlist[{index}] contains control characters")
        if "[REDACTED:" in literal:
            raise PolicyError(f"redaction.allowlist[{index}] cannot contain redaction placeholders")
        if literal not in allowlist:
            allowlist.append(literal)

    return {
        "schema_version": 1,
        "bundle": {
            "name": name.strip(),
            "description": description,
            "max_file_bytes": max_file,
            "max_total_bytes": max_total,
        },
        "files": files,
        "environment": environment,
        "system": system,
        "redaction": {
            "emails": emails,
            "ip_addresses": ip_addresses,
            "custom": custom,
            "allowlist": allowlist,
        },
    }


def load_policy(path: str | Path) -> dict:
    try:
        with open(path, "r", encoding="utf-8-sig") as fh:
            data = json.load(fh)
    except FileNotFoundError as exc:
        raise PolicyError(f"policy file not found: {path}") from exc
    except json.JSONDecodeError as exc:
        raise PolicyError(f"policy is not valid JSON: {exc.msg} (line {exc.lineno})") from exc
    except UnicodeDecodeError as exc:
        raise PolicyError("policy file must be UTF-8 text") from exc
    return normalize_policy(data)


def starter_policy() -> dict:
    return {
        "schema_version": 1,
        "bundle": {
            "name": "support-bundle",
            "description": "Diagnostics selected by an explicit allowlist",
            "max_file_bytes": DEFAULT_MAX_FILE,
            "max_total_bytes": DEFAULT_MAX_TOTAL,
        },
        "files": [],
        "environment": [],
        "system": False,
        "redaction": {"emails": True, "ip_addresses": False, "custom": [], "allowlist": []},
    }


def policy_rule_summary(policy: dict) -> dict:
    """Non-sensitive policy facts that are safe to mention in a bundle manifest."""
    red = policy["redaction"]
    return {
        "emails": red["emails"],
        "ip_addresses": red["ip_addresses"],
        "custom_rule_ids": [rule["id"] for rule in red["custom"]],
        "allowlist_literals": len(red["allowlist"]),
    }


def _inside(child: Path, parent: Path) -> bool:
    try:
        child.relative_to(parent)
        return True
    except ValueError:
        return False


def plan_policy(policy_path: str | Path, *, environ: dict | None = None) -> dict:
    """Metadata-only plan: never opens selected files, only stats paths."""
    path = Path(policy_path)
    policy = load_policy(path)
    policy_dir = path.expanduser().resolve().parent
    env = os.environ if environ is None else environ
    errors: list[dict] = []
    warnings: list[dict] = []
    files_out: list[dict] = []
    limits = policy["bundle"]
    total = 0
    max_file = limits["max_file_bytes"]
    max_total = limits["max_total_bytes"]
    total_flagged = False

    for index, entry in enumerate(policy["files"]):
        source = entry["source"]
        dest = entry["as"]
        archive_path = f"files/{dest}"
        candidate = policy_dir / source
        info = {
            "index": index,
            "source": source,
            "as": dest,
            "archive_path": archive_path,
            "status": "ok",
            "size": None,
            "readable": None,
        }
        resolved = candidate.resolve(strict=False)
        if not _inside(resolved, policy_dir):
            info["status"] = "source_outside_policy"
            errors.append({"code": "source_outside_policy", "entry": index, "source": source, "message": "source resolves outside the policy directory"})
            files_out.append(info)
            continue
        try:
            st = os.lstat(candidate)
        except FileNotFoundError:
            info["status"] = "missing_file"
            errors.append({"code": "missing_file", "entry": index, "source": source, "message": "selected file does not exist"})
            files_out.append(info)
            continue
        except OSError as exc:
            info["status"] = "unreadable"
            errors.append({"code": "unreadable", "entry": index, "source": source, "message": f"cannot stat file: {exc.strerror or exc}"})
            files_out.append(info)
            continue
        if stat.S_ISLNK(st.st_mode) or os.path.islink(candidate):
            info["status"] = "symlink"
            errors.append({"code": "symlink_source", "entry": index, "source": source, "message": "symlinks are refused; select the real file"})
            files_out.append(info)
            continue
        if stat.S_ISDIR(st.st_mode):
            info["status"] = "directory"
            errors.append({"code": "not_regular_file", "entry": index, "source": source, "message": "directories are refused; list files explicitly"})
            files_out.append(info)
            continue
        if not stat.S_ISREG(st.st_mode):
            info["status"] = "not_regular"
            errors.append({"code": "not_regular_file", "entry": index, "source": source, "message": "only regular files can be collected"})
            files_out.append(info)
            continue
        info["size"] = st.st_size
        info["readable"] = os.access(candidate, os.R_OK)
        if st.st_size > max_file:
            info["status"] = "file_too_large"
            errors.append({"code": "file_too_large", "entry": index, "source": source, "message": f"file is {st.st_size} bytes; limit is {max_file}"})
        total += st.st_size
        if total > max_total and not total_flagged:
            total_flagged = True
            info["status"] = "total_too_large"
            errors.append({"code": "total_too_large", "entry": index, "source": source, "message": f"selected files total more than {max_total} bytes"})
        for segment in dest.split("/"):
            if SENSITIVE_NAME_RE.search(segment):
                warnings.append({"code": "sensitive_destination_name", "entry": index, "message": f"destination '{dest}' contains a sensitive-looking name; rename 'as' if it leaks context"})
                break
        files_out.append(info)

    environment_out = []
    for name in policy["environment"]:
        sensitive = bool(SENSITIVE_NAME_RE.search(name))
        environment_out.append({
            "name": name,
            "present": name in env,
            "will_redact": sensitive,
            "value_length": len(env[name]) if name in env else 0,
        })
        if sensitive:
            warnings.append({"code": "sensitive_environment_name", "message": f"environment variable {name} looks secret-bearing; its value will be fully redacted"})

    for literal in policy["redaction"]["allowlist"]:
        if len(literal) < 4:
            warnings.append({"code": "short_allowlist_literal", "message": "an allowlist literal is shorter than 4 characters and can over-match"})
    if not policy["files"] and not policy["environment"] and not policy["system"]:
        errors.append({"code": "no_inputs", "entry": None, "message": "policy selects no files, environment variables or system metadata"})
    if policy["files"] and not files_out:
        errors.append({"code": "no_inputs", "entry": None, "message": "no readable inputs remain"})

    return {
        "watermark": WATERMARK,
        "tool_version": __version__,
        "policy_name": policy["bundle"]["name"],
        "policy_digest": canonical_digest(policy),
        "policy_dir": str(policy_dir),
        "ok": not errors,
        "errors": errors,
        "warnings": warnings,
        "files": files_out,
        "environment": environment_out,
        "system": policy["system"],
        "limits": {"max_file_bytes": max_file, "max_total_bytes": max_total, "total_bytes": total},
        "counts": {
            "files": len(policy["files"]),
            "ready": sum(1 for f in files_out if f["status"] == "ok"),
            "errors": len(errors),
            "warnings": len(warnings),
        },
        "policy_summary": policy_rule_summary(policy),
    }


def system_metadata() -> dict:
    """Minimal local runtime metadata without hostname, username or network data."""
    return {
        "os": platform.system(),
        "os_release": platform.release(),
        "machine": platform.machine(),
        "python": platform.python_version(),
    }
