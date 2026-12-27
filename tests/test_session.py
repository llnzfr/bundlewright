import hashlib
import io
import json
import os
import stat
import unittest
import warnings
import zipfile
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

try:
    from .helpers import TempCase, base_policy, zip_members
except ImportError:  # unittest discover -s tests
    from helpers import TempCase, base_policy, zip_members

from bundlewright.collect import CollectError, build_session, stage_policy
from bundlewright.policy import PolicyError
from bundlewright.session import (
    ReviewRequired,
    SessionError,
    acknowledge,
    load_session,
    override_literal,
    package_session,
    read_ack,
    session_summary,
    set_decision,
    valid_ack,
)
from bundlewright.verify import VerifyIOError, verify_bundle


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def build_zip(path: Path, items: list[tuple[str, bytes, int | None]]) -> None:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
            for name, data, attr in items:
                if attr is None:
                    zf.writestr(name, data)
                else:
                    info = zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0))
                    info.compress_type = zipfile.ZIP_DEFLATED
                    info.external_attr = attr
                    info.create_system = 3
                    zf.writestr(info, data)


def members_to_items(members: dict[str, bytes]) -> list[tuple[str, bytes, int | None]]:
    return [(name, data, None) for name, data in members.items()]


def rehash_members(members: dict[str, bytes]) -> dict[str, bytes]:
    """Recompute manifest file hashes/sizes/totals and checksums without fixing redaction facts."""
    updated = dict(members)
    manifest = json.loads(updated["manifest.json"].decode("utf-8"))
    for item in manifest["files"]:
        data = updated[item["path"]]
        item["sha256"] = sha256(data)
        item["size"] = len(data)
    manifest["totals"] = {
        "files": len(manifest["files"]),
        "bytes": sum(item["size"] for item in manifest["files"]),
        "redactions": sum(sum(item["redactions"].values()) for item in manifest["files"]),
    }
    updated["manifest.json"] = (json.dumps(manifest, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    lines = []
    for name in sorted(k for k in updated if k != "checksums.sha256"):
        lines.append(f"{sha256(updated[name])}  {name}\n")
    updated["checksums.sha256"] = "".join(lines).encode("utf-8")
    return updated


class CollectTests(TempCase):
    def test_stage_sample_creates_session(self):
        session, session_dir = self.stage_sample()
        self.assertTrue((session_dir / "session.json").is_file())
        self.assertEqual(session["bundle"]["name"], "acme-support")
        self.assertEqual(len(session["files"]), 6)
        kinds = [e["kind"] for e in session["files"]]
        self.assertEqual(kinds, ["file", "file", "file", "file", "environment", "system"])
        self.assertRegex(session["fingerprint"], r"^[0-9a-f]{64}$")
        self.assertFalse(read_ack(session_dir))
        summary = session_summary(session_dir, session)
        self.assertFalse(summary["reviewed"])
        self.assertEqual(summary["counts"]["files_included"], 6)
        self.assertEqual(summary["counts"]["files_excluded"], 0)
        self.assertGreater(summary["counts"]["redactions"], 10)

    def test_session_keeps_originals_locally_but_redacts_outputs(self):
        session, session_dir = self.stage_sample()
        raw_session = (session_dir / "session.json").read_text(encoding="utf-8")
        self.assertIn("alice@example.com", raw_session)
        self.assertIn("app-demo-password", raw_session)
        log = next(e for e in session["files"] if e["path"] == "files/logs/app.log")
        self.assertIn("alice@example.com", log["original_text"])
        self.assertNotIn("alice@example.com", log["redacted_text"])
        self.assertNotIn("app-demo-password", log["redacted_text"])
        self.assertNotIn("alice@example.com", json.dumps(log["findings"]))
        self.assertNotIn("CUST-000123", log["redacted_text"])
        self.assertEqual(log["classes"].get("customer.id"), 1)
        self.assertEqual(log["classes"].get("pii.home_path"), 1)

    def test_environment_entry_redacts_sensitive_names_and_values(self):
        session, _ = self.stage_sample()
        env = next(e for e in session["files"] if e["kind"] == "environment")
        parsed = json.loads(env["redacted_text"])
        self.assertEqual(parsed["APP_MODE"], "production")
        self.assertTrue(parsed["API_TOKEN"].startswith("[REDACTED:secret.env:"))
        self.assertEqual(parsed["MISSING_VAR"], "<UNSET>")
        self.assertNotIn("plain-looking-token-value", env["redacted_text"])
        original = json.loads(env["original_text"])
        self.assertEqual(original["API_TOKEN"], "plain-looking-token-value")
        self.assertEqual(original["MISSING_VAR"], "<UNSET>")
        self.assertNotIn("plain-looking-token-value", json.dumps(env["findings"]))
        self.assertIn(env["source"], ("(process environment)",))

    def test_system_entry_is_minimal(self):
        session, _ = self.stage_sample()
        system = next(e for e in session["files"] if e["kind"] == "system")
        parsed = json.loads(system["redacted_text"])
        self.assertEqual(set(parsed), {"os", "os_release", "machine", "python"})
        self.assertNotIn("hostname", parsed)
        self.assertNotIn("username", parsed)

    def test_system_and_environment_entries_optional(self):
        self.write("inputs/app.log", "hello\n")
        policy = self.write_base_policy()
        session = build_session(policy, environ={})
        self.assertEqual([e["kind"] for e in session["files"]], ["file"])
        self.assertEqual(session["files"][0]["path"], "files/logs/app.log")

    def test_stage_refuses_non_empty_session_directory(self):
        policy = self.build_sample()
        session_dir = self.tmp / "taken"
        session_dir.mkdir()
        (session_dir / "keep.txt").write_text("x", encoding="utf-8")
        with self.assertRaisesRegex(CollectError, "not empty"):
            stage_policy(policy, session_dir, environ=self.sample_environ())
        self.assertTrue((session_dir / "keep.txt").is_file())

    def test_stage_accepts_existing_empty_directory(self):
        policy = self.build_sample()
        session_dir = self.tmp / "empty"
        session_dir.mkdir()
        session = stage_policy(policy, session_dir, environ=self.sample_environ())
        self.assertTrue((session_dir / "session.json").is_file())
        self.assertEqual(len(session["files"]), 6)

    def test_stage_refuses_file_as_session_path(self):
        policy = self.build_sample()
        target = self.write("not-a-dir", "x")
        with self.assertRaisesRegex(CollectError, "not a directory"):
            stage_policy(policy, target, environ=self.sample_environ())

    def test_binary_file_fails_closed_without_session(self):
        self.write("inputs/app.log", b"text\x00binary")
        policy = self.write_base_policy()
        session_dir = self.tmp / "session"
        with self.assertRaises(CollectError) as ctx:
            stage_policy(policy, session_dir, environ={})
        self.assertEqual(ctx.exception.problems[0]["code"], "binary_file")
        self.assertFalse(session_dir.exists())

    def test_invalid_utf8_fails_closed(self):
        self.write("inputs/app.log", b"\xff\xfe\xfa")
        policy = self.write_base_policy()
        with self.assertRaises(CollectError) as ctx:
            stage_policy(policy, self.tmp / "s", environ={})
        self.assertEqual(ctx.exception.problems[0]["code"], "invalid_utf8")
        self.assertFalse((self.tmp / "s").exists())

    def test_missing_file_fails_closed_at_plan(self):
        policy = self.write_base_policy()
        with self.assertRaises(CollectError) as ctx:
            stage_policy(policy, self.tmp / "s", environ={})
        self.assertTrue(any(p["code"] == "missing_file" for p in ctx.exception.problems))

    def test_symlink_fails_closed(self):
        real = self.write("inputs/real.log", "ok\n")
        link = self.tmp / "inputs/app.log"
        try:
            os.symlink(real, link)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks are not permitted on this system")
        policy = self.write_base_policy()
        with self.assertRaises(CollectError) as ctx:
            stage_policy(policy, self.tmp / "s", environ={})
        self.assertIn("symlink_source", [p["code"] for p in ctx.exception.problems])

    def test_invalid_policy_raises_policy_error_from_build(self):
        policy = self.write_policy({"schema_version": 1})
        with self.assertRaises(PolicyError):
            build_session(policy)

    def test_no_inputs_fails(self):
        policy = self.write_policy(base_policy(files=[]))
        with self.assertRaises(CollectError):
            build_session(policy, environ={})

    def test_placeholders_differ_across_sessions(self):
        session_one, _ = self.stage_sample("s1")
        session_two, _ = self.stage_sample("s2")
        log_one = next(e for e in session_one["files"] if e["path"] == "files/logs/app.log")
        log_two = next(e for e in session_two["files"] if e["path"] == "files/logs/app.log")
        self.assertNotEqual(log_one["redacted_text"], log_two["redacted_text"])
        self.assertIn("alice@example.com", log_one["original_text"])
        self.assertNotIn("alice@example.com", log_one["redacted_text"])

    def test_same_placeholder_within_session(self):
        self.write("inputs/app.log", "a alice@example.com b alice@example.com\n")
        policy = self.write_base_policy()
        session = build_session(policy, environ={})
        entry = session["files"][0]
        email_findings = [f for f in entry["findings"] if f["rule"] == "email"]
        self.assertEqual(len(email_findings), 2)
        self.assertEqual(email_findings[0]["placeholder"], email_findings[1]["placeholder"])

    def test_policy_allowlist_kept_in_files(self):
        session, _ = self.stage_sample()
        cfg = next(e for e in session["files"] if e["path"] == "files/config/config.json")
        self.assertIn("noreply@acme.example", cfg["redacted_text"])
        self.assertNotIn("owner@example.com", cfg["redacted_text"])
        self.assertNotIn("json-demo-password", cfg["redacted_text"])


class SessionStateTests(TempCase):
    def test_load_session_accepts_file_or_directory(self):
        session, session_dir = self.stage_sample()
        by_dir = load_session(session_dir)
        by_file = load_session(session_dir / "session.json")
        self.assertEqual(by_dir["fingerprint"], by_file["fingerprint"])
        self.assertEqual(by_dir["fingerprint"], session["fingerprint"])

    def test_load_session_missing_or_malformed(self):
        with self.assertRaises(SessionError):
            load_session(self.tmp / "nope")
        bad_dir = self.tmp / "bad"
        bad_dir.mkdir()
        (bad_dir / "session.json").write_text("{oops", encoding="utf-8")
        with self.assertRaises(SessionError):
            load_session(bad_dir)
        (bad_dir / "session.json").write_text("[]", encoding="utf-8")
        with self.assertRaises(SessionError):
            load_session(bad_dir)

    def test_load_session_rejects_missing_keys_and_bad_salt(self):
        session, session_dir = self.stage_sample()
        data = json.loads((session_dir / "session.json").read_text(encoding="utf-8"))
        data.pop("policy_digest")
        (session_dir / "session.json").write_text(json.dumps(data), encoding="utf-8")
        with self.assertRaisesRegex(SessionError, "missing"):
            load_session(session_dir)
        data = dict(session)
        data["salt"] = "zz"
        (self.tmp / "bad-salt").mkdir()
        (self.tmp / "bad-salt/session.json").write_text(json.dumps(data), encoding="utf-8")
        with self.assertRaisesRegex(SessionError, "salt"):
            load_session(self.tmp / "bad-salt")

    def test_load_session_detects_fingerprint_and_content_tamper(self):
        session, session_dir = self.stage_sample()
        path = session_dir / "session.json"
        data = json.loads(path.read_text(encoding="utf-8"))
        data["files"][0]["redacted_text"] = data["files"][0]["redacted_text"] + "tamper"
        path.write_text(json.dumps(data), encoding="utf-8")
        with self.assertRaisesRegex(SessionError, "hash mismatch|fingerprint"):
            load_session(session_dir)

    def test_fingerprint_changes_on_decision_and_override(self):
        session, session_dir = self.stage_sample()
        start = session["fingerprint"]
        set_decision(session_dir, session, "files/logs/app.log", "exclude")
        self.assertNotEqual(session["fingerprint"], start)
        changed = session["fingerprint"]
        set_decision(session_dir, session, "files/logs/app.log", "include")
        self.assertEqual(session["fingerprint"], start)
        override_literal(session_dir, session, "keep", "alice@example.com")
        self.assertNotEqual(session["fingerprint"], start)
        self.assertNotEqual(session["fingerprint"], changed)

    def test_decision_validation(self):
        session, session_dir = self.stage_sample()
        with self.assertRaises(SessionError):
            set_decision(session_dir, session, "files/logs/app.log", "maybe")
        with self.assertRaises(SessionError):
            set_decision(session_dir, session, "files/nope.log", "exclude")
        before = session["fingerprint"]
        set_decision(session_dir, session, "files/logs/app.log", "include")
        self.assertEqual(session["fingerprint"], before)

    def test_ack_validation_and_invalidation(self):
        session, session_dir = self.stage_sample()
        for reviewer in ("", "   ", "a\nb", "x" * 121, None):
            with self.assertRaises(SessionError):
                acknowledge(session_dir, session, reviewer)  # type: ignore[arg-type]
        ack = acknowledge(session_dir, session, "  Ada Reviewer  ")
        self.assertEqual(ack["reviewer"], "Ada Reviewer")
        self.assertTrue(ack["confirm"])
        self.assertEqual(ack["watermark"], "llnzfr")
        self.assertEqual(ack["files_included"], 6)
        self.assertEqual(valid_ack(session_dir, session)["session_fingerprint"], session["fingerprint"])
        set_decision(session_dir, session, "files/logs/app.log", "exclude")
        self.assertIsNone(read_ack(session_dir))
        with self.assertRaises(ReviewRequired):
            valid_ack(session_dir, session)

    def test_stale_or_tampered_ack_rejected(self):
        session, session_dir = self.stage_sample()
        acknowledge(session_dir, session, "Ada")
        ack_path = session_dir / "ack.json"
        ack = json.loads(ack_path.read_text(encoding="utf-8"))
        ack["session_fingerprint"] = "0" * 64
        ack_path.write_text(json.dumps(ack), encoding="utf-8")
        with self.assertRaisesRegex(ReviewRequired, "stale"):
            valid_ack(session_dir, session)
        ack = json.loads(ack_path.read_text(encoding="utf-8"))
        ack["session_fingerprint"] = session["fingerprint"]
        ack["confirm"] = False
        ack_path.write_text(json.dumps(ack), encoding="utf-8")
        with self.assertRaises(ReviewRequired):
            valid_ack(session_dir, session)
        ack_path.write_text("{bad", encoding="utf-8")
        with self.assertRaises(SessionError):
            read_ack(session_dir)

    def test_summary_fields(self):
        session, session_dir = self.stage_sample()
        summary = session_summary(session_dir, session)
        for key in ("watermark", "tool_version", "bundle", "session_dir", "fingerprint", "reviewed", "ack", "ack_error", "files", "counts", "overrides", "next_step"):
            self.assertIn(key, summary)
        self.assertEqual(summary["counts"]["files_total"], 6)
        self.assertIn("bundlewright serve", summary["next_step"])
        acknowledge(session_dir, session, "Ada")
        summary = session_summary(session_dir, session)
        self.assertTrue(summary["reviewed"])
        self.assertEqual(summary["reviewer"], "Ada")
        self.assertIn("bundlewright package", summary["next_step"])
        self.assertEqual(summary["ack"]["reviewer"], "Ada")


class PackageTests(TempCase):
    def test_package_before_ack_refused(self):
        session, session_dir = self.stage_sample()
        out = self.tmp / "out.zip"
        with self.assertRaises(ReviewRequired):
            package_session(session_dir, out)
        self.assertFalse(out.exists())

    def test_package_full_bundle_and_no_leaks(self):
        session, session_dir = self.stage_sample()
        acknowledge(session_dir, session, "Ada Reviewer")
        result = self.package(session_dir)
        out = Path(result["bundle"])
        self.assertTrue(out.is_file())
        self.assertTrue(Path(result["sidecar"]).is_file())
        self.assertEqual(result["files"], 6)
        self.assertEqual(result["reviewer"], "Ada Reviewer")
        members = zip_members(out)
        expected = {
            "manifest.json", "REVIEW.md", "redactions.jsonl", "checksums.sha256",
            "files/logs/app.log", "files/config/config.json", "files/config/worker.env",
            "files/config/metrics.toml", "files/environment.json", "files/system.json",
        }
        self.assertEqual(set(members), expected)
        manifest = json.loads(members["manifest.json"])
        self.assertEqual(manifest["schema_version"], 1)
        self.assertEqual(manifest["tool"], "bundlewright")
        self.assertEqual(manifest["tool_version"], "1.0.0")
        self.assertEqual(manifest["watermark"], "llnzfr")
        self.assertEqual(manifest["bundle"]["name"], "acme-support")
        self.assertEqual(manifest["review"]["reviewer"], "Ada Reviewer")
        self.assertEqual(manifest["review"]["session_fingerprint"], session["fingerprint"])
        self.assertEqual(manifest["totals"]["files"], 6)
        self.assertEqual(manifest["totals"]["redactions"], result["redactions"])
        self.assertEqual(manifest["policy_summary"]["custom_rule_ids"], ["customer_id"])
        self.assertEqual(manifest["policy_summary"]["allowlist_literals"], 1)
        self.assertEqual(manifest["policy_summary"]["manual_redact_terms"], 0)
        self.assertEqual([f["path"] for f in manifest["files"]], sorted(f["path"] for f in manifest["files"]))
        # No source paths, originals hashes, session salt or original secrets in the bundle.
        bundle_bytes = b"\n".join(members.values())
        bundle_text = bundle_bytes.decode("utf-8")
        for secret in (
            "alice@example.com", "tok_abcdef1234567890", "app-demo-password", "CUST-000123",
            "/home/alice/app", "not-a-known-pattern-key", "json-demo-password", "owner@example.com",
            "plain-looking-token-value", "admin@acme.example", "env-pass-value", "toml-demo-secret",
        ):
            self.assertNotIn(secret, bundle_text, secret)
        for forbidden in ("inputs/app.log", "inputs/config.json", "session.json", session["salt"], self.tmp.name):
            self.assertNotIn(forbidden, bundle_text, forbidden)
        original_hash = sha256((self.tmp / "inputs/app.log").read_bytes())
        manifest_text = members["manifest.json"].decode("utf-8")
        self.assertNotIn(original_hash, manifest_text)
        self.assertIn("noreply@acme.example", bundle_text)
        # redactions.jsonl: JSONL records, no raw values.
        records = [json.loads(line) for line in members["redactions.jsonl"].decode("utf-8").splitlines() if line.strip()]
        self.assertEqual(len(records), result["redactions"])
        for rec in records:
            self.assertEqual(set(rec), {"file", "rule", "class", "placeholder", "location"})
            self.assertNotIn("alice@example.com", json.dumps(rec))
        # checksums.sha256 style and hashes.
        lines = members["checksums.sha256"].decode("utf-8").splitlines()
        self.assertEqual(len(lines), len(members) - 1)
        for line in lines:
            digest, name = line.split("  ", 1)
            self.assertEqual(digest, sha256(members[name]))
            self.assertNotEqual(name, "checksums.sha256")
        self.assertEqual(Path(result["sidecar"]).read_text(encoding="utf-8"), f"{result['sha256']}  {out.name}\n")
        review = members["REVIEW.md"].decode("utf-8")
        self.assertIn("Ada Reviewer", review)
        self.assertIn("not anonymization", review)
        self.assertIn("checksums.sha256", review)
        report = verify_bundle(out, Path(result["sidecar"]))
        self.assertTrue(report["ok"], report["violations"])
        self.assertEqual(report["checks"]["sender_digest"], "matched")
        self.assertEqual(report["summary"]["files"], 6)
        self.assertEqual(report["summary"]["reviewer"], "Ada Reviewer")

    def test_package_is_deterministic_for_same_ack(self):
        session, session_dir = self.stage_sample()
        acknowledge(session_dir, session, "Ada")
        first = package_session(session_dir, self.tmp / "a.zip")
        second = package_session(session_dir, self.tmp / "b.zip")
        self.assertEqual(first["sha256"], second["sha256"])
        self.assertEqual((self.tmp / "a.zip").read_bytes(), (self.tmp / "b.zip").read_bytes())

    def test_exclusion_flow_requires_reack(self):
        session, session_dir = self.stage_sample()
        acknowledge(session_dir, session, "Ada")
        set_decision(session_dir, session, "files/config/config.json", "exclude")
        with self.assertRaises(ReviewRequired):
            package_session(session_dir, self.tmp / "out.zip")
        summary = session_summary(session_dir, session)
        self.assertFalse(summary["reviewed"])
        self.assertEqual(summary["counts"]["files_excluded"], 1)
        self.assertEqual(summary["counts"]["files_included"], 5)
        acknowledge(session_dir, session, "Ada")
        result = self.package(session_dir)
        members = zip_members(Path(result["bundle"]))
        self.assertNotIn("files/config/config.json", members)
        self.assertEqual(result["files"], 5)
        self.assertEqual(result["excluded"], ["files/config/config.json"])
        manifest = json.loads(members["manifest.json"])
        self.assertEqual(manifest["skipped"], [{"path": "files/config/config.json", "reason": "excluded by reviewer"}])
        self.assertEqual(manifest["review"]["excluded_files"], ["files/config/config.json"])
        self.assertIn("files/config/config.json", members["REVIEW.md"].decode("utf-8"))
        self.assertTrue(verify_bundle(Path(result["bundle"]))["ok"])

    def test_all_excluded_cannot_package(self):
        session, session_dir = self.stage_sample()
        for entry in session["files"]:
            set_decision(session_dir, session, entry["path"], "exclude")
        acknowledge(session_dir, session, "Ada")
        with self.assertRaisesRegex(SessionError, "no files are included"):
            package_session(session_dir, self.tmp / "out.zip")

    def test_override_keep_literal_and_verify(self):
        session, session_dir = self.stage_sample()
        acknowledge(session_dir, session, "Ada")
        # A new override invalidates the acknowledgement.
        session, changed = override_literal(session_dir, session, "keep", "alice@example.com")
        self.assertTrue(changed)
        self.assertFalse(read_ack(session_dir))
        log = next(e for e in session["files"] if e["path"] == "files/logs/app.log")
        self.assertIn("alice@example.com", log["redacted_text"])
        self.assertEqual(sum(1 for f in log["findings"] if f["rule"] == "email"), 0)
        self.assertEqual(session["overrides"]["allowlist"], ["alice@example.com"])
        same, changed_again = override_literal(session_dir, session, "keep", "alice@example.com")
        self.assertFalse(changed_again)
        acknowledge(session_dir, session, "Ada")
        result = self.package(session_dir)
        members = zip_members(Path(result["bundle"]))
        self.assertIn("alice@example.com", members["files/logs/app.log"].decode("utf-8"))
        manifest = json.loads(members["manifest.json"])
        self.assertEqual(manifest["policy_summary"]["allowlist_literals"], 2)
        self.assertEqual(len(manifest["policy_summary"]["allowlist_hashes"]), 2)
        self.assertNotIn("alice@example.com", members["manifest.json"].decode("utf-8"))
        report = verify_bundle(Path(result["bundle"]), result["sidecar"])
        self.assertTrue(report["ok"], report["violations"])
        # Un-keep restores redaction and invalidates acknowledgement again.
        session, changed = override_literal(session_dir, session, "unkeep", "alice@example.com")
        self.assertTrue(changed)
        self.assertFalse(read_ack(session_dir))
        log = next(e for e in session["files"] if e["path"] == "files/logs/app.log")
        self.assertNotIn("alice@example.com", log["redacted_text"])

    def test_override_redact_literal_not_in_bundle(self):
        session, session_dir = self.stage_sample()
        session, changed = override_literal(session_dir, session, "redact", "PROJECT-FALCON-77")
        self.assertTrue(changed)
        log = next(e for e in session["files"] if e["path"] == "files/logs/app.log")
        self.assertNotIn("PROJECT-FALCON-77", log["redacted_text"])
        self.assertIn("[REDACTED:manual.redact:", log["redacted_text"])
        self.assertIn("manual.term", [f["rule"] for f in log["findings"]])
        self.assertIn("PROJECT-FALCON-77", session["overrides"]["redact_terms"])
        self.assertEqual(session_summary(session_dir, session)["overrides"]["redact_terms_count"], 1)
        acknowledge(session_dir, session, "Ada")
        result = self.package(session_dir)
        members = zip_members(Path(result["bundle"]))
        bundle_text = b"\n".join(members.values()).decode("utf-8")
        self.assertNotIn("PROJECT-FALCON-77", bundle_text)
        manifest = json.loads(members["manifest.json"])
        self.assertEqual(manifest["policy_summary"]["manual_redact_terms"], 1)
        self.assertTrue(verify_bundle(Path(result["bundle"]))["ok"])
        # Unredact restores the literal.
        session, changed = override_literal(session_dir, session, "unredact", "PROJECT-FALCON-77")
        self.assertTrue(changed)
        log = next(e for e in session["files"] if e["path"] == "files/logs/app.log")
        self.assertIn("PROJECT-FALCON-77", log["redacted_text"])

    def test_override_conflicts_and_validation(self):
        session, session_dir = self.stage_sample()
        # unkeep of a base allowlist literal has its own message.
        with self.assertRaisesRegex(SessionError, "policy allowlist"):
            override_literal(session_dir, session, "unkeep", "noreply@acme.example")
        session, changed = override_literal(session_dir, session, "keep", "PROJECT-FALCON-77")
        self.assertTrue(changed)
        with self.assertRaisesRegex(SessionError, "currently kept"):
            override_literal(session_dir, session, "redact", "PROJECT-FALCON-77")
        override_literal(session_dir, session, "unkeep", "PROJECT-FALCON-77")
        session, changed = override_literal(session_dir, session, "redact", "alice@example.com")
        self.assertTrue(changed)
        with self.assertRaisesRegex(SessionError, "currently marked for redaction"):
            override_literal(session_dir, session, "keep", "alice@example.com")
        override_literal(session_dir, session, "unredact", "alice@example.com")
        same, changed = override_literal(session_dir, session, "keep", "noreply@acme.example")
        self.assertFalse(changed)
        same, changed = override_literal(session_dir, session, "unredact", "never-added")
        self.assertFalse(changed)
        same, changed = override_literal(session_dir, session, "unkeep", "never-added")
        self.assertFalse(changed)
        with self.assertRaises(SessionError):
            override_literal(session_dir, session, "keep", "x")
        with self.assertRaises(SessionError):
            override_literal(session_dir, session, "keep", " x")
        with self.assertRaises(SessionError):
            override_literal(session_dir, session, "keep", "x\n")
        with self.assertRaises(SessionError):
            override_literal(session_dir, session, "keep", "y" * 257)
        with self.assertRaises(SessionError):
            override_literal(session_dir, session, "keep", "[REDACTED:pii.email:0123456789]")
        with self.assertRaises(SessionError):
            override_literal(session_dir, session, "bogus", "valid-literal")
        with self.assertRaises(SessionError):
            override_literal(session_dir, session, "keep", 5)  # type: ignore[arg-type]

    def test_overrides_persist_after_reload(self):
        session, session_dir = self.stage_sample()
        override_literal(session_dir, session, "redact", "PROJECT-FALCON-77")
        override_literal(session_dir, session, "keep", "alice@example.com")
        reloaded = load_session(session_dir)
        self.assertEqual(reloaded["overrides"]["redact_terms"], ["PROJECT-FALCON-77"])
        self.assertEqual(reloaded["overrides"]["allowlist"], ["alice@example.com"])
        log = next(e for e in reloaded["files"] if e["path"] == "files/logs/app.log")
        self.assertIn("alice@example.com", log["redacted_text"])
        self.assertNotIn("PROJECT-FALCON-77", log["redacted_text"])


class VerifyTests(TempCase):
    def make_bundle(self) -> tuple[Path, Path, dict[str, bytes]]:
        idx = len(list(self.tmp.glob("vs-*")))
        session, session_dir = self.stage_sample(f"vs-{idx}")
        acknowledge(session_dir, session, "Ada")
        result = package_session(session_dir, self.tmp / f"out-{idx}.bundle.zip")
        return Path(result["bundle"]), Path(result["sidecar"]), zip_members(Path(result["bundle"]))

    def verify_members(self, members: dict[str, bytes], **kwargs):
        items = members_to_items(members)
        if kwargs.get("extra"):
            items = items + kwargs["extra"]
        if kwargs.get("drop"):
            items = [item for item in items if item[0] not in set(kwargs["drop"])]
        path = self.tmp / f"mutated-{len(list(self.tmp.glob('mutated-*')))}.zip"
        build_zip(path, items)
        return verify_bundle(path), path

    def codes(self, report):
        return {v["code"] for v in report["violations"]}

    def test_valid_bundle_with_and_without_sidecar(self):
        bundle, sidecar, members = self.make_bundle()
        report = verify_bundle(bundle)
        self.assertTrue(report["ok"])
        self.assertEqual(report["sender_digest"]["status"], "not_provided")
        self.assertEqual(report["checks"]["sender_digest"], "not_provided")
        self.assertEqual(set(report["checks"]) >= {"manifest", "member_set", "hashes", "redaction_records", "residual_scan", "checksums", "path_safety"}, True)
        report = verify_bundle(bundle, sidecar)
        self.assertTrue(report["ok"])
        self.assertEqual(report["sender_digest"]["status"], "matched")
        self.assertEqual(len(report["violations"]), 0)

    def test_io_errors(self):
        with self.assertRaises(VerifyIOError):
            verify_bundle(self.tmp / "missing.zip")
        bundle, _, _ = self.make_bundle()
        with self.assertRaises(VerifyIOError):
            verify_bundle(bundle, self.tmp / "missing.sha256")
        self.write("not-a-zip.zip", b"this is not a zip")
        report = verify_bundle(self.tmp / "not-a-zip.zip")
        self.assertFalse(report["ok"])
        self.assertIn("invalid_zip", self.codes(report))
        with mock.patch("bundlewright.verify.MAX_BUNDLE_BYTES", 10):
            with self.assertRaises(VerifyIOError):
                verify_bundle(bundle)

    def test_sidecar_mismatch_and_invalid(self):
        bundle, sidecar, _ = self.make_bundle()
        wrong = self.tmp / "wrong.sha256"
        wrong.write_text("0" * 64 + "  x.zip\n", encoding="utf-8")
        report = verify_bundle(bundle, wrong)
        self.assertFalse(report["ok"])
        self.assertEqual(report["sender_digest"]["status"], "mismatch")
        self.assertIn("sender_digest_mismatch", self.codes(report))
        bad = self.tmp / "bad.sha256"
        bad.write_text("nonsense\n", encoding="utf-8")
        report = verify_bundle(bundle, bad)
        self.assertFalse(report["ok"])
        self.assertIn("sender_digest_invalid", self.codes(report))

    def test_tampered_file_hash_and_size(self):
        _, _, members = self.make_bundle()
        members["files/logs/app.log"] += b"tampered\n"
        report, _ = self.verify_members(members)
        self.assertFalse(report["ok"])
        self.assertIn("hash_mismatch", self.codes(report))
        self.assertIn("size_mismatch", self.codes(report))

    def test_extra_and_missing_member(self):
        _, _, members = self.make_bundle()
        report, _ = self.verify_members(members, extra=[("files/extra.txt", b"hi\n", None)])
        self.assertFalse(report["ok"])
        self.assertIn("undeclared_member", self.codes(report))
        report, _ = self.verify_members(members, drop=["REVIEW.md"])
        self.assertFalse(report["ok"])
        self.assertIn("missing_member", self.codes(report))
        report, _ = self.verify_members(members, drop=["manifest.json"])
        self.assertFalse(report["ok"])
        self.assertIn("manifest_invalid", self.codes(report))
        report, _ = self.verify_members(members, drop=["redactions.jsonl"])
        self.assertFalse(report["ok"])
        self.assertIn("missing_member", self.codes(report))

    def test_unsafe_paths_and_symlinks(self):
        _, _, members = self.make_bundle()
        for bad_name in ("../evil.txt", "/abs.txt", "files/../evil.txt", "C:/evil.txt"):
            report, _ = self.verify_members(members, extra=[(bad_name, b"evil", None)])
            self.assertFalse(report["ok"], bad_name)
            self.assertIn("unsafe_path", self.codes(report), bad_name)
        self.assertFalse((self.tmp / "evil.txt").exists())
        self.assertFalse((self.tmp.parent / "evil.txt").exists())
        symlink_attr = (stat.S_IFLNK | 0o777) << 16
        report, _ = self.verify_members(members, extra=[("files/link", b"target", symlink_attr)])
        self.assertFalse(report["ok"])
        self.assertIn("symlink_member", self.codes(report))
        fifo_attr = (stat.S_IFIFO | 0o644) << 16
        report, _ = self.verify_members(members, extra=[("files/pipe", b"", fifo_attr)])
        self.assertIn("special_member", self.codes(report))
        report, _ = self.verify_members(members, extra=[("files/", b"", None)])
        self.assertIn("unexpected_directory", self.codes(report))

    def test_duplicate_member(self):
        _, _, members = self.make_bundle()
        report, _ = self.verify_members(members, extra=[("files/logs/app.log", b"duplicate", None)])
        self.assertFalse(report["ok"])
        self.assertIn("duplicate_member", self.codes(report))

    def test_manifest_malformed_and_unsafe_manifest_path(self):
        _, _, members = self.make_bundle()
        members["manifest.json"] = b"{not json"
        report, _ = self.verify_members(members)
        self.assertFalse(report["ok"])
        self.assertIn("manifest_invalid", self.codes(report))
        self.assertEqual(report["checks"]["manifest"], "failed")
        _, _, members = self.make_bundle()
        manifest = json.loads(members["manifest.json"])
        manifest["files"][0]["path"] = "../escape.txt"
        members["manifest.json"] = (json.dumps(manifest, indent=2) + "\n").encode()
        report, _ = self.verify_members(members)
        self.assertFalse(report["ok"])
        self.assertIn("unsafe_manifest_path", self.codes(report))

    def test_residual_secret_caught(self):
        _, _, members = self.make_bundle()
        cfg = members["files/config/config.json"].decode("utf-8")
        self.assertIn('"service": "checkout"', cfg)
        members["files/config/config.json"] = cfg.replace('"service": "checkout"', '"service": "leak@example.com"').encode("utf-8")
        members = rehash_members(members)
        report, _ = self.verify_members(members)
        self.assertFalse(report["ok"])
        self.assertIn("residual_pattern", self.codes(report))
        residual = [v for v in report["violations"] if v["code"] == "residual_pattern"]
        self.assertTrue(all("leak@example.com" not in json.dumps(v) for v in residual))
        self.assertEqual(report["checks"]["residual_scan"], "failed")

    def test_unrecorded_placeholder_caught(self):
        _, _, members = self.make_bundle()
        cfg = members["files/config/config.json"].decode("utf-8")
        members["files/config/config.json"] = cfg.replace('"service": "checkout"', '"service": "[REDACTED:secret.fake:0123456789]"').encode("utf-8")
        members = rehash_members(members)
        report, _ = self.verify_members(members)
        self.assertFalse(report["ok"])
        self.assertIn("unrecorded_placeholder", self.codes(report))

    def test_redaction_count_mismatch_and_unknown_file(self):
        _, _, members = self.make_bundle()
        lines = members["redactions.jsonl"].decode("utf-8").splitlines()
        members["redactions.jsonl"] = ("\n".join(lines[1:]) + "\n").encode("utf-8")
        members = rehash_members(members)
        report, _ = self.verify_members(members)
        self.assertFalse(report["ok"])
        self.assertIn("redaction_count_mismatch", self.codes(report))
        _, _, members = self.make_bundle()
        rec = {"file": "files/never-seen.log", "rule": "email", "class": "pii.email", "placeholder": "[REDACTED:pii.email:0123456789]", "location": "line 1"}
        members["redactions.jsonl"] = (members["redactions.jsonl"].decode("utf-8") + json.dumps(rec) + "\n").encode("utf-8")
        members = rehash_members(members)
        report, _ = self.verify_members(members)
        self.assertFalse(report["ok"])
        self.assertIn("redaction_unknown_file", self.codes(report))

    def test_invalid_redactions_and_placeholder(self):
        _, _, members = self.make_bundle()
        members["redactions.jsonl"] = members["redactions.jsonl"] + b"{bad line\n"
        members = rehash_members(members)
        report, _ = self.verify_members(members)
        self.assertIn("redactions_invalid", self.codes(report))

    def test_checksums_tamper_and_malformed(self):
        _, _, members = self.make_bundle()
        lines = members["checksums.sha256"].decode("utf-8").splitlines()
        digest, name = lines[0].split("  ", 1)
        lines[0] = ("0" * 64) + "  " + name
        members["checksums.sha256"] = ("\n".join(lines) + "\n").encode("utf-8")
        report, _ = self.verify_members(members)
        self.assertFalse(report["ok"])
        self.assertIn("checksums_mismatch", self.codes(report))
        _, _, members = self.make_bundle()
        members["checksums.sha256"] = members["checksums.sha256"] + b"garbage\n"
        report, _ = self.verify_members(members)
        self.assertFalse(report["ok"])
        self.assertIn("checksums_invalid", self.codes(report))
        _, _, members = self.make_bundle()
        lines = members["checksums.sha256"].decode("utf-8").splitlines()
        members["checksums.sha256"] = ("\n".join(lines[1:]) + "\n").encode("utf-8")
        report, _ = self.verify_members(members)
        self.assertIn("checksums_member_set", self.codes(report))

    def test_totals_mismatch(self):
        _, _, members = self.make_bundle()
        manifest = json.loads(members["manifest.json"])
        manifest["totals"]["redactions"] += 1
        members["manifest.json"] = (json.dumps(manifest, indent=2) + "\n").encode("utf-8")
        members["checksums.sha256"] = "\n".join(
            f"{sha256(members[n])}  {n}" for n in sorted(members) if n != "checksums.sha256"
        ).encode() + b"\n"
        report, _ = self.verify_members(members)
        self.assertFalse(report["ok"])
        self.assertIn("totals_mismatch", self.codes(report))

    def test_size_limits_protect_against_large_members(self):
        bundle, _, _ = self.make_bundle()
        with mock.patch("bundlewright.verify.MAX_MEMBER_BYTES", 10), mock.patch("bundlewright.verify.MAX_UNCOMPRESSED_BYTES", 30):
            report = verify_bundle(bundle)
        self.assertFalse(report["ok"])
        self.assertIn("member_too_large", self.codes(report))


if __name__ == "__main__":
    unittest.main()
