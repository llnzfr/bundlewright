"""Layered redaction with per-session placeholders and no raw-value findings."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import tomllib
from collections import Counter

from .policy import SENSITIVE_NAME_RE

PLACEHOLDER_RE = re.compile(r"\[REDACTED:[a-z][a-z0-9_.-]*:[0-9a-f]{10}\]")

_ASSIGN_KEY = (
    r"[\"']?[A-Za-z0-9_.-]*?(?:password|passwd|pwd|pass|secret|token|api[_-]?key|apikey|"
    r"access[_-]?key|private[_-]?key|signing[_-]?key|credential|authorization|client[_-]?secret|session[_-]?id)"
    r"[A-Za-z0-9_.-]*[\"']?"
)
ASSIGN_LINE_RE = re.compile(
    rf"(?im)^(?P<prefix>[ \t]*(?:export[ \t]+)?)(?P<key>{_ASSIGN_KEY})(?P<sep>[ \t]*[:=][ \t]*)(?P<val>[^\n]+)$"
)
ASSIGN_INLINE_RE = re.compile(
    rf"(?i)(?P<prefix>[{{,( \t])(?P<key>{_ASSIGN_KEY})(?P<sep>[ \t]*[:=][ \t]*)"
    r"(?P<val>\"(?:[^\"\\\n]|\\.)*\"|'[^'\n]*'|[^\s,;&]+)"
)

_PROVIDER_RULES = (
    ("provider-key", r"\b(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{8,}\b"),
    ("github-token", r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
    ("aws-access-key", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ("slack-token", r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    ("google-key", r"\bAIza[0-9A-Za-z_-]{20,}\b"),
    ("sk-key", r"\bsk-(?:ant-)?[A-Za-z0-9_-]{20,}\b"),
)
_PEM_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\b")
_BEARER_RE = re.compile(r"(?i)\b(bearer)[ \t]+([A-Za-z0-9._~+/=-]{6,})")
_BASIC_RE = re.compile(r"(?i)\b(basic)[ \t]+([A-Za-z0-9+/=]{8,})")
_CONN_RE = re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|mssql|sqlserver)://[^\s\"'<>]+")
_URL_CRED_RE = re.compile(r"\b([a-z][a-z0-9+.-]*://)([^/\s:@]+):([^@\s/]+)@")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b")
_HOME_RE = re.compile(r"(?:[A-Za-z]:\\Users\\[^\\\s\"']+|/(?:home|Users)/[^/\s\"']+)")
_YAML_BLOCK_RE = re.compile(r"^(?P<indent>[ \t]*)(?P<key>[\"']?[A-Za-z_][A-Za-z0-9_.-]*[\"']?)[ \t]*:[ \t]*(?P<indicator>[|>][-+]?)[ \t]*(?:#.*)?(?P<nl>\r?\n)?$")
_ENV_LINE_RE = re.compile(r"^(?P<prefix>[ \t]*(?:export[ \t]+)?)(?P<key>[A-Za-z_][A-Za-z0-9_]*)(?P<sep>[ \t]*=[ \t]*)(?P<val>.*?)(?P<nl>\r?\n)?$")


class RedactionError(ValueError):
    """Redaction could not preserve a structured format safely."""


def key_is_sensitive(key: str) -> bool:
    plain = key.strip().strip("\"'")
    camel_split = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", plain)
    return bool(SENSITIVE_NAME_RE.search(plain) or SENSITIVE_NAME_RE.search(camel_split))


def _quote_preserving_replacement(match, placeholder: str) -> str:
    raw_value = match.group("val").lstrip()
    # Always quote the placeholder: unquoted [REDACTED:...] would become a YAML
    # flow sequence instead of a string. Quoted values stay valid TOML and JSON-ish.
    quote = raw_value[0] if raw_value and raw_value[0] in "\"'" else '"'
    return f"{match.group('prefix')}{match.group('key')}{match.group('sep')}{quote}{placeholder}{quote}"


def count_findings(findings: list[dict]) -> tuple[dict[str, int], dict[str, int]]:
    classes = Counter()
    rules = Counter()
    for finding in findings:
        classes[finding["class"]] += 1
        rules[finding["rule"]] += 1
    return dict(sorted(classes.items())), dict(sorted(rules.items()))


class Placeholders:
    """Stable within one bundle, unlinkable across bundles (random session salt)."""

    def __init__(self, salt: bytes | None = None):
        self.salt = salt if salt is not None else os.urandom(32)
        if len(self.salt) < 16:
            raise ValueError("placeholder salt is too short")

    def make(self, class_id: str, raw_value: str) -> str:
        token = hmac.new(self.salt, (class_id + "\x00" + raw_value).encode("utf-8"), hashlib.sha256).hexdigest()[:10]
        return f"[REDACTED:{class_id}:{token}]"


class Redactor:
    def __init__(
        self,
        redaction_config: dict,
        *,
        salt: bytes | None = None,
        extra_allowlist: list[str] | None = None,
        extra_redact_terms: list[str] | None = None,
        placeholders: Placeholders | None = None,
    ):
        config = redaction_config.get("redaction", redaction_config) if isinstance(redaction_config, dict) else {}
        self.emails = bool(config.get("emails", True))
        self.ip_addresses = bool(config.get("ip_addresses", False))
        self.custom = list(config.get("custom", []) or [])
        self.allowlist = list(config.get("allowlist", []) or [])
        for literal in extra_allowlist or []:
            if literal not in self.allowlist:
                self.allowlist.append(literal)
        self.allowset = set(self.allowlist)
        if placeholders is not None:
            self.placeholders = placeholders
        else:
            self.placeholders = Placeholders(salt)
        self.extra_redact_terms = sorted({t for t in (extra_redact_terms or []) if t}, key=lambda t: (-len(t), t))

    # -- rule engine -------------------------------------------------------
    def _allowed(self, value: str) -> bool:
        return value in self.allowset

    def _sub(self, text: str, pattern, rule: str, class_id: str, findings: list[dict], *, value_fn=None, replacement_fn=None, location: str | None = None):
        def callback(match):
            raw = match.group(0)
            if "[REDACTED:" in raw:
                return raw
            value = value_fn(match) if value_fn is not None else raw
            if value is None:
                value = raw
            if self._allowed(value) or self._allowed(raw):
                return raw
            placeholder = self.placeholders.make(class_id, value)
            where = location if location is not None else f"line {text.count(chr(10), 0, match.start()) + 1}"
            findings.append({"rule": rule, "class": class_id, "placeholder": placeholder, "location": where})
            if replacement_fn is not None:
                return replacement_fn(match, placeholder)
            return placeholder

        return pattern.sub(callback, text)

    def _redact_yaml_blocks(self, text: str, findings: list[dict], location: str | None = None) -> str:
        if "|" not in text and ">" not in text:
            return text
        lines = text.splitlines(keepends=True)
        out: list[str] = []
        i = 0
        while i < len(lines):
            raw = lines[i]
            m = _YAML_BLOCK_RE.match(raw)
            if m and key_is_sensitive(m.group("key")):
                indent = len(m.group("indent"))
                j = i + 1
                block: list[str] = []
                while j < len(lines):
                    nxt = lines[j]
                    if nxt.strip() == "":
                        block.append(nxt)
                        j += 1
                        continue
                    nxt_indent = len(nxt) - len(nxt.lstrip(" \t"))
                    if nxt_indent <= indent:
                        break
                    block.append(nxt)
                    j += 1
                content = "".join(block).rstrip("\r\n")
                if content and "[REDACTED:" not in content and not self._allowed(content):
                    placeholder = self.placeholders.make("secret.assignment", content)
                    where = location if location is not None else f"line {i + 1}"
                    findings.append({"rule": "sensitive-block", "class": "secret.assignment", "placeholder": placeholder, "location": where})
                    out.append(f"{m.group('indent')}{m.group('key')}: \"{placeholder}\"{m.group('nl') or ''}")
                    i = j
                    continue
            out.append(raw)
            i += 1
        return "".join(out)

    def _redact_plain(self, text: str, findings: list[dict], *, location: str | None = None, yaml_blocks: bool = False) -> str:
        if yaml_blocks:
            text = self._redact_yaml_blocks(text, findings, location=location)
        # 1. Policy custom rules run first, in policy order.
        for rule in self.custom:
            text = self._sub(text, re.compile(rule["pattern"]), f"custom.{rule['id']}", rule["class"], findings, location=location)
        # 2. Reviewer-added terms to redact (manual, never stored with values in the bundle).
        for term in self.extra_redact_terms:
            text = self._sub(text, re.compile(re.escape(term)), "manual.term", "manual.redact", findings, location=location)
        # 3. High-confidence secret shapes before assignment rules so a whole
        #    value such as "Bearer <token>" is not partially consumed.
        text = self._sub(text, _PEM_RE, "pem-private-key", "secret.private_key", findings, location=location)
        text = self._sub(text, _JWT_RE, "jwt", "secret.jwt", findings, location=location)
        text = self._sub(text, _CONN_RE, "connection-string", "secret.connection_string", findings, location=location)
        text = self._sub(
            text, _URL_CRED_RE, "url-credential", "secret.url_credential", findings,
            value_fn=lambda m: m.group(3),
            replacement_fn=lambda m, p: f"{m.group(1)}{m.group(2)}:{p}@",
            location=location,
        )
        text = self._sub(
            text, _BEARER_RE, "bearer-token", "secret.bearer", findings,
            value_fn=lambda m: m.group(2),
            replacement_fn=lambda m, p: f"{m.group(1)} {p}",
            location=location,
        )
        text = self._sub(
            text, _BASIC_RE, "basic-auth", "secret.basic", findings,
            value_fn=lambda m: m.group(2),
            replacement_fn=lambda m, p: f"{m.group(1)} {p}",
            location=location,
        )
        for rule_name, pattern in _PROVIDER_RULES:
            text = self._sub(text, re.compile(pattern), rule_name, "secret.api_key", findings, location=location)
        # 4. Sensitive assignments: whole rest of a line first, then inline JSON-like.
        text = self._sub(
            text, ASSIGN_LINE_RE, "sensitive-assignment", "secret.assignment", findings,
            value_fn=lambda m: m.group("val").strip().strip("\"'"),
            replacement_fn=_quote_preserving_replacement,
            location=location,
        )
        text = self._sub(
            text, ASSIGN_INLINE_RE, "sensitive-inline", "secret.assignment", findings,
            value_fn=lambda m: m.group("val").strip().strip("\"'"),
            replacement_fn=_quote_preserving_replacement,
            location=location,
        )
        # 5. PII and network identity.
        if self.emails:
            text = self._sub(text, _EMAIL_RE, "email", "pii.email", findings, location=location)
        if self.ip_addresses:
            text = self._sub(text, _IPV4_RE, "ipv4", "network.ipv4", findings, location=location)
        text = self._sub(text, _HOME_RE, "home-path", "pii.home_path", findings, location=location)
        return text

    def redact_text(self, text: str, *, yaml_blocks: bool = False) -> tuple[str, list[dict]]:
        findings: list[dict] = []
        return self._redact_plain(text, findings, yaml_blocks=yaml_blocks), findings

    # -- structured formats ------------------------------------------------
    def _redact_json_value(self, value, path: str, findings: list[dict]):
        if isinstance(value, dict):
            out = {}
            for key, child in value.items():
                child_path = f"{path}.{key}" if path != "$" else f"$.{key}"
                if key_is_sensitive(str(key)):
                    if isinstance(child, str) and "[REDACTED:" in child:
                        out[key] = child
                        continue
                    raw = child if isinstance(child, str) else json.dumps(child, ensure_ascii=False, sort_keys=True)
                    placeholder = self.placeholders.make("secret.structural", raw)
                    findings.append({"rule": "sensitive-field", "class": "secret.structural", "placeholder": placeholder, "location": child_path})
                    out[key] = placeholder
                else:
                    out[key] = self._redact_json_value(child, child_path, findings)
            return out
        if isinstance(value, list):
            return [self._redact_json_value(item, f"{path}[{idx}]", findings) for idx, item in enumerate(value)]
        if isinstance(value, str):
            if "[REDACTED:" in value:
                return value
            nested: list[dict] = []
            text = self._redact_plain(value, nested, location=path)
            findings.extend(nested)
            return text
        return value

    def _redact_json_document(self, text: str) -> tuple[str, list[dict]]:
        parsed = json.loads(text)
        findings: list[dict] = []
        redacted = self._redact_json_value(parsed, "$", findings)
        output = json.dumps(redacted, indent=2, ensure_ascii=False) + "\n"
        json.loads(output)  # structure must remain valid
        return output, findings

    def _redact_jsonl(self, text: str) -> tuple[str, list[dict]]:
        findings: list[dict] = []
        out_lines: list[str] = []
        lines = text.splitlines()
        for idx, line in enumerate(lines, 1):
            if not line.strip():
                out_lines.append("")
                continue
            parsed = json.loads(line)
            item_findings: list[dict] = []
            redacted = self._redact_json_value(parsed, "$", item_findings)
            for finding in item_findings:
                if finding["location"] == "$":
                    finding["location"] = f"line {idx}"
                else:
                    finding["location"] = f"line {idx} {finding['location']}"
            findings.extend(item_findings)
            out_lines.append(json.dumps(redacted, ensure_ascii=False, separators=(",", ":")))
        trailing = "\n" if text.endswith("\n") or not text else ""
        return "\n".join(out_lines) + trailing, findings

    def _redact_env(self, text: str) -> tuple[str, list[dict]]:
        findings: list[dict] = []
        out: list[str] = []
        for idx, line in enumerate(text.splitlines(keepends=True), 1):
            body = line.rstrip("\r\n")
            nl = line[len(body):]
            m = _ENV_LINE_RE.match(body)
            if m and key_is_sensitive(m.group("key")):
                raw_value = m.group("val")
                if raw_value and "[REDACTED:" not in raw_value and not self._allowed(raw_value.strip("\"'")):
                    placeholder = self.placeholders.make("secret.env", raw_value.strip("\"'"))
                    findings.append({"rule": "sensitive-env", "class": "secret.env", "placeholder": placeholder, "location": f"line {idx}"})
                    out.append(f"{m.group('prefix')}{m.group('key')}{m.group('sep')}{placeholder}{nl}")
                else:
                    out.append(line)
                continue
            nested: list[dict] = []
            redacted = self._redact_plain(body + nl, nested)
            # Re-number nested findings relative to this line.
            for finding in nested:
                finding["location"] = f"line {idx}"
            findings.extend(nested)
            out.append(redacted)
        return "".join(out), findings

    def redact_file(self, text: str, dest_path: str) -> tuple[str, list[dict], list[str]]:
        """Return (redacted_text, findings, notices) for one allowlisted text file."""
        name = dest_path.rsplit("/", 1)[-1].lower()
        ext = name.rsplit(".", 1)[-1] if "." in name else ""
        notices: list[str] = []
        if name == ".env" or name.endswith(".env") or ext == "env":
            redacted, findings = self._redact_env(text)
            return redacted, findings, notices
        if ext == "json":
            try:
                redacted, findings = self._redact_json_document(text)
                return redacted, findings, notices
            except (json.JSONDecodeError, ValueError):
                notices.append("json_parse_failed_text_redaction_used")
                redacted, findings = self.redact_text(text)
                return redacted, findings, notices
        if ext in ("jsonl", "ndjson"):
            try:
                redacted, findings = self._redact_jsonl(text)
                return redacted, findings, notices
            except (json.JSONDecodeError, ValueError):
                notices.append("jsonl_parse_failed_text_redaction_used")
                redacted, findings = self.redact_text(text)
                return redacted, findings, notices
        if ext == "toml":
            original_valid = True
            try:
                tomllib.loads(text)
            except tomllib.TOMLDecodeError:
                original_valid = False
            redacted, findings = self.redact_text(text)
            if original_valid:
                try:
                    tomllib.loads(redacted)
                except tomllib.TOMLDecodeError as exc:
                    raise RedactionError("redaction would break the TOML document structure") from exc
            else:
                notices.append("toml_parse_failed_text_redaction_used")
            return redacted, findings, notices
        if ext in ("yaml", "yml"):
            redacted, findings = self.redact_text(text, yaml_blocks=True)
            notices.append("yaml_structural_validation_not_available")
            return redacted, findings, notices
        redacted, findings = self.redact_text(text)
        return redacted, findings, notices


def allowlist_hashes(allowlist: list[str]) -> list[str]:
    return sorted({hashlib.sha256(literal.encode("utf-8")).hexdigest() for literal in allowlist})


def scan_residual(text: str, *, emails: bool, ip_addresses: bool, allowlist_hashes_: set[str] | None = None) -> list[dict]:
    """Scan redacted output for built-in secret/PII patterns still present.

    Returns findings without raw values. Custom policy regexes are not stored in
    the manifest, so this scan covers built-in rules only.
    """
    allowed = allowlist_hashes_ or set()
    found: list[dict] = []

    def check(pattern, rule: str, class_id: str, *, value_fn=None):
        def cb(match):
            raw = match.group(0)
            if "[REDACTED:" in raw:
                return raw
            value = value_fn(match) if value_fn is not None else raw
            if value is None:
                value = raw
            value = value.strip().strip("\"'")
            if value in ("", "<UNSET>"):
                return raw
            digest = hashlib.sha256(value.encode("utf-8")).hexdigest()
            digest_raw = hashlib.sha256(raw.encode("utf-8")).hexdigest()
            if digest in allowed or digest_raw in allowed:
                return raw
            found.append({"rule": rule, "class": class_id, "line": text.count("\n", 0, match.start()) + 1})
            return raw

        pattern.sub(cb, text)

    check(_PEM_RE, "pem-private-key", "secret.private_key")
    check(_JWT_RE, "jwt", "secret.jwt")
    check(_CONN_RE, "connection-string", "secret.connection_string")
    check(_URL_CRED_RE, "url-credential", "secret.url_credential", value_fn=lambda m: m.group(3))
    check(_BEARER_RE, "bearer-token", "secret.bearer", value_fn=lambda m: m.group(2))
    check(_BASIC_RE, "basic-auth", "secret.basic", value_fn=lambda m: m.group(2))
    for rule_name, pattern in _PROVIDER_RULES:
        check(re.compile(pattern), rule_name, "secret.api_key")
    check(ASSIGN_LINE_RE, "sensitive-assignment", "secret.assignment", value_fn=lambda m: m.group("val").rstrip(",;").strip())
    check(ASSIGN_INLINE_RE, "sensitive-inline", "secret.assignment", value_fn=lambda m: m.group("val"))
    if emails:
        check(_EMAIL_RE, "email", "pii.email")
    if ip_addresses:
        check(_IPV4_RE, "ipv4", "network.ipv4")
    check(_HOME_RE, "home-path", "pii.home_path")
    return found


def redact_environment_json(text: str, redactor: Redactor) -> tuple[str, list[dict]]:
    """Redact a JSON object of selected environment values (local session format).

    Secret-looking variable names are always replaced, even when their value
    does not match a pattern. Other values pass through the text rules.
    """
    data = json.loads(text)
    if not isinstance(data, dict):
        raise RedactionError("environment snapshot must be a JSON object")
    findings: list[dict] = []
    redacted: dict[str, str] = {}
    for name, value in data.items():
        if not isinstance(value, str):
            value = "<UNSET>" if value is None else str(value)
        where = f"$.{name}"
        if value == "<UNSET>":
            redacted[name] = value
            continue
        if key_is_sensitive(name):
            placeholder = redactor.placeholders.make("secret.env", value)
            findings.append({"rule": "sensitive-env", "class": "secret.env", "placeholder": placeholder, "location": where})
            redacted[name] = placeholder
        else:
            new_value, nested = redactor.redact_text(value)
            for finding in nested:
                finding["location"] = where
            findings.extend(nested)
            redacted[name] = new_value
    output = json.dumps(redacted, indent=2, ensure_ascii=False) + "\n"
    json.loads(output)
    return output, findings
