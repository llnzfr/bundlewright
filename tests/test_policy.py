import json
import os
import unittest
from pathlib import Path

try:
    from .helpers import TempCase, base_policy
except ImportError:  # unittest discover -s tests
    from helpers import TempCase, base_policy

from bundlewright.policy import (
    PolicyError,
    canonical_digest,
    load_policy,
    normalize_policy,
    plan_policy,
    policy_rule_summary,
    starter_policy,
    system_metadata,
)

REPO = Path(__file__).resolve().parent.parent


class NormalizePolicyTests(unittest.TestCase):
    def test_starter_policy_normalizes(self):
        policy = normalize_policy(starter_policy())
        self.assertEqual(policy["bundle"]["name"], "support-bundle")
        self.assertTrue(policy["redaction"]["emails"])
        self.assertFalse(policy["redaction"]["ip_addresses"])
        self.assertEqual(policy["files"], [])
        self.assertEqual(policy["environment"], [])
        self.assertFalse(policy["system"])

    def test_minimal_policy_gets_defaults(self):
        policy = normalize_policy({"schema_version": 1, "bundle": {"name": "x"}})
        self.assertEqual(policy["bundle"]["max_file_bytes"], 1024 * 1024)
        self.assertEqual(policy["bundle"]["max_total_bytes"], 5 * 1024 * 1024)
        self.assertEqual(policy["redaction"], {"emails": True, "ip_addresses": False, "custom": [], "allowlist": []})

    def test_not_object(self):
        for value in ([], "x", None, 3):
            with self.assertRaises(PolicyError):
                normalize_policy(value)

    def test_unknown_top_level_field(self):
        data = base_policy()
        data["extra"] = 1
        with self.assertRaisesRegex(PolicyError, "unknown policy field"):
            normalize_policy(data)

    def test_schema_version_required(self):
        for value in (0, 2, "1", None, True):
            data = base_policy()
            data["schema_version"] = value
            with self.assertRaises(PolicyError):
                normalize_policy(data)

    def test_bundle_required_fields(self):
        for bundle in (None, "x", {}, {"name": ""}, {"name": "   "}, {"name": 3}, {"name": "x" * 81}, {"name": "a\nb"}):
            data = base_policy()
            data["bundle"] = bundle
            with self.assertRaises(PolicyError):
                normalize_policy(data)

    def test_bundle_description_and_unknown_fields(self):
        data = base_policy()
        data["bundle"]["description"] = 3
        with self.assertRaises(PolicyError):
            normalize_policy(data)
        data = base_policy()
        data["bundle"]["extra"] = True
        with self.assertRaises(PolicyError):
            normalize_policy(data)
        data = base_policy()
        data["bundle"]["description"] = "ok"
        self.assertEqual(normalize_policy(data)["bundle"]["description"], "ok")

    def test_bundle_size_limits(self):
        cases = [
            {"max_file_bytes": 0}, {"max_file_bytes": -1}, {"max_file_bytes": "10"},
            {"max_file_bytes": True}, {"max_total_bytes": 0}, {"max_total_bytes": None},
            {"max_file_bytes": 20, "max_total_bytes": 10},
            {"max_total_bytes": 1024 * 1024 * 1024},
        ]
        for patch in cases:
            data = base_policy()
            data["bundle"].update(patch)
            with self.assertRaises(PolicyError, msg=str(patch)):
                normalize_policy(data)

    def test_files_must_be_list(self):
        data = base_policy()
        data["files"] = {}
        with self.assertRaises(PolicyError):
            normalize_policy(data)

    def test_file_entry_rules(self):
        bad_entries = [
            "inputs/a.log",
            {"source": "a.log", "extra": 1},
            {"source": ""},
            {"source": "/etc/passwd"},
            {"source": "C:/Windows/win.ini"},
            {"source": "inputs\\a.log"},
            {"source": "../a.log"},
            {"source": "inputs/../a.log"},
            {"source": "inputs//a.log"},
            {"source": "inputs/./a.log"},
            {"source": "inputs/"},
            {"source": "a" * 241},
            {"source": "a.log\n"},
            {"source": "a.log", "as": "../x.log"},
            {"source": "a.log", "as": "/x.log"},
            {"source": "a.log", "as": "x\\y.log"},
            {"source": "a.log", "as": "environment.json"},
            {"source": "a.log", "as": "SYSTEM.JSON"},
        ]
        for entry in bad_entries:
            data = base_policy()
            data["files"] = [entry]
            with self.assertRaises(PolicyError, msg=str(entry)):
                normalize_policy(data)

    def test_duplicate_source_and_destination(self):
        data = base_policy()
        data["files"] = [{"source": "a.log", "as": "x.log"}, {"source": "a.log", "as": "y.log"}]
        with self.assertRaisesRegex(PolicyError, "duplicate source"):
            normalize_policy(data)
        data = base_policy()
        data["files"] = [{"source": "a.log", "as": "x.log"}, {"source": "b.log", "as": "x.log"}]
        with self.assertRaisesRegex(PolicyError, "duplicate destination"):
            normalize_policy(data)

    def test_destination_defaults_to_source(self):
        data = base_policy()
        data["files"] = [{"source": "logs/a.log"}]
        policy = normalize_policy(data)
        self.assertEqual(policy["files"][0]["as"], "logs/a.log")

    def test_environment_validation(self):
        cases = [["1ABC"], ["A-B"], [""], [3], ["A B"], ["A"] * 51]
        for env in cases:
            data = base_policy()
            data["environment"] = env
            with self.assertRaises(PolicyError, msg=str(env)):
                normalize_policy(data)
        data = base_policy()
        data["environment"] = ["A", "A"]
        with self.assertRaisesRegex(PolicyError, "duplicate environment"):
            normalize_policy(data)
        data = base_policy()
        data["environment"] = "A"
        with self.assertRaises(PolicyError):
            normalize_policy(data)

    def test_system_must_be_bool(self):
        for value in ("true", 1, None):
            data = base_policy()
            data["system"] = value
            with self.assertRaises(PolicyError):
                normalize_policy(data)

    def test_redaction_flags(self):
        for field in ("emails", "ip_addresses"):
            for value in ("true", 1, None):
                data = base_policy()
                data["redaction"][field] = value
                with self.assertRaises(PolicyError):
                    normalize_policy(data)
        data = base_policy()
        data["redaction"]["extra"] = True
        with self.assertRaises(PolicyError):
            normalize_policy(data)

    def test_custom_rule_validation(self):
        bad_rules = [
            "x",
            {"id": "a", "pattern": "x", "extra": 1},
            {"id": "A", "pattern": "x"},
            {"id": "1abc", "pattern": "x"},
            {"id": "a", "pattern": "x"},
            {"id": "ok_id", "pattern": ""},
            {"id": "ok_id", "pattern": "("},
            {"id": "ok_id", "pattern": "x" * 201},
            {"id": "ok_id", "pattern": "a\nb"},
            {"id": "ok_id", "pattern": "(a+)+"},
            {"id": "ok_id", "pattern": "(a*)*b"},
            {"id": "ok_id", "pattern": "a*"},
            {"id": "ok_id", "pattern": "x", "class": "Bad Class"},
            {"id": "ok_id", "pattern": "x", "class": ""},
        ]
        for rule in bad_rules:
            data = base_policy()
            data["redaction"]["custom"] = [rule]
            with self.assertRaises(PolicyError, msg=str(rule)):
                normalize_policy(data)
        data = base_policy()
        data["redaction"]["custom"] = [{"id": "ticket", "pattern": "T-[0-9]+"}]
        policy = normalize_policy(data)
        self.assertEqual(policy["redaction"]["custom"][0]["class"], "custom.ticket")

    def test_custom_rule_duplicate_id_and_limit(self):
        data = base_policy()
        data["redaction"]["custom"] = [
            {"id": "ticket", "pattern": "T-1"},
            {"id": "ticket", "pattern": "T-2"},
        ]
        with self.assertRaisesRegex(PolicyError, "duplicate custom rule"):
            normalize_policy(data)
        data = base_policy()
        data["redaction"]["custom"] = [{"id": f"rule{i}", "pattern": f"X{i}"} for i in range(51)]
        with self.assertRaisesRegex(PolicyError, "at most 50"):
            normalize_policy(data)

    def test_allowlist_validation(self):
        bad = [[""], ["x" * 257], [3], ["a\nb"], ["[REDACTED:pii.email:0123456789]"], ["x"] * 201]
        for allow in bad:
            data = base_policy()
            data["redaction"]["allowlist"] = allow
            with self.assertRaises(PolicyError, msg=str(allow)[:40]):
                normalize_policy(data)
        data = base_policy()
        data["redaction"]["allowlist"] = ["keep@example.com", "keep@example.com"]
        self.assertEqual(normalize_policy(data)["redaction"]["allowlist"], ["keep@example.com"])

    def test_policy_digest_is_stable(self):
        one = normalize_policy(base_policy())
        two = normalize_policy(base_policy())
        self.assertEqual(canonical_digest(one), canonical_digest(two))
        two["bundle"]["name"] = "other"
        self.assertNotEqual(canonical_digest(one), canonical_digest(two))

    def test_rule_summary_excludes_patterns_and_literals(self):
        data = base_policy()
        data["redaction"]["custom"] = [{"id": "ticket", "pattern": "SECRET-[0-9]+"}]
        data["redaction"]["allowlist"] = ["someone@example.com"]
        summary = policy_rule_summary(normalize_policy(data))
        self.assertEqual(summary["custom_rule_ids"], ["ticket"])
        self.assertNotIn("SECRET-[0-9]+", json.dumps(summary))
        self.assertNotIn("someone@example.com", json.dumps(summary))

    def test_system_metadata_has_no_identity(self):
        meta = system_metadata()
        self.assertEqual(set(meta), {"os", "os_release", "machine", "python"})
        self.assertNotIn("hostname", meta)


class LoadPolicyTests(TempCase):
    def test_load_valid_policy(self):
        path = self.write_base_policy()
        policy = load_policy(path)
        self.assertEqual(policy["files"][0]["source"], "inputs/app.log")

    def test_missing_policy(self):
        with self.assertRaisesRegex(PolicyError, "not found"):
            load_policy(self.tmp / "missing.json")

    def test_invalid_json(self):
        path = self.write("bad.json", "{not json")
        with self.assertRaisesRegex(PolicyError, "not valid JSON"):
            load_policy(path)

    def test_non_utf8_policy(self):
        path = self.write("bad.json", b"\xff\xfe{}")
        with self.assertRaisesRegex(PolicyError, "UTF-8"):
            load_policy(path)

    def test_bom_policy_is_accepted(self):
        path = self.write("bom.json", ("\ufeff" + json.dumps(base_policy())).encode("utf-8"))
        self.assertEqual(load_policy(path)["bundle"]["name"], "test-bundle")


class PlanPolicyTests(TempCase):
    def test_plan_ok_metadata_only(self):
        self.write("inputs/app.log", b"\x00\xff\xfe binary content is not read by plan")
        policy_path = self.write_base_policy()
        plan = plan_policy(policy_path, environ={})
        self.assertTrue(plan["ok"])
        self.assertEqual(plan["counts"]["files"], 1)
        self.assertEqual(plan["counts"]["ready"], 1)
        self.assertEqual(plan["files"][0]["status"], "ok")
        self.assertIsInstance(plan["files"][0]["size"], int)
        self.assertEqual(plan["watermark"], "llnzfr")
        self.assertNotIn("hello", json.dumps(plan))

    def test_plan_missing_file(self):
        policy_path = self.write_base_policy()
        plan = plan_policy(policy_path, environ={})
        self.assertFalse(plan["ok"])
        self.assertEqual(plan["errors"][0]["code"], "missing_file")
        self.assertEqual(plan["files"][0]["status"], "missing_file")
        self.assertEqual(plan["counts"]["ready"], 0)

    def test_plan_directory_refused(self):
        (self.tmp / "inputs/app.log").mkdir(parents=True)
        plan = plan_policy(self.write_base_policy(), environ={})
        self.assertFalse(plan["ok"])
        self.assertEqual(plan["errors"][0]["code"], "not_regular_file")

    def test_plan_file_too_large(self):
        self.write("inputs/app.log", "x" * 100)
        data = base_policy()
        data["bundle"]["max_file_bytes"] = 10
        data["bundle"]["max_total_bytes"] = 1000
        plan = plan_policy(self.write_policy(data), environ={})
        self.assertFalse(plan["ok"])
        self.assertEqual(plan["errors"][0]["code"], "file_too_large")

    def test_plan_total_too_large(self):
        self.write("inputs/app.log", "x" * 100)
        data = base_policy()
        data["bundle"]["max_file_bytes"] = 100
        data["bundle"]["max_total_bytes"] = 50
        # max_file > max_total is rejected by schema, so use two files.
        data["bundle"]["max_file_bytes"] = 40
        data["bundle"]["max_total_bytes"] = 50
        data["files"] = [{"source": "inputs/a.bin", "as": "a.bin"}, {"source": "inputs/b.bin", "as": "b.bin"}]
        self.write("inputs/a.bin", "x" * 30)
        self.write("inputs/b.bin", "y" * 30)
        plan = plan_policy(self.write_policy(data), environ={})
        self.assertFalse(plan["ok"])
        self.assertIn("total_too_large", [e["code"] for e in plan["errors"]])

    def test_plan_no_inputs(self):
        data = base_policy(files=[])
        plan = plan_policy(self.write_policy(data), environ={})
        self.assertFalse(plan["ok"])
        self.assertEqual(plan["errors"][0]["code"], "no_inputs")

    def test_plan_environment_report_and_warnings(self):
        self.write("inputs/app.log", "ok\n")
        data = base_policy(environment=["APP_MODE", "API_TOKEN", "OPENAI_API_KEY"])
        data["redaction"]["allowlist"] = ["abc"]
        plan = plan_policy(self.write_policy(data), environ={"APP_MODE": "prod", "API_TOKEN": "plain"})
        self.assertTrue(plan["ok"])
        env = {item["name"]: item for item in plan["environment"]}
        self.assertTrue(env["APP_MODE"]["present"])
        self.assertFalse(env["APP_MODE"]["will_redact"])
        self.assertTrue(env["API_TOKEN"]["will_redact"])
        self.assertFalse(env["OPENAI_API_KEY"]["present"])
        self.assertTrue(env["OPENAI_API_KEY"]["will_redact"])
        codes = [w["code"] for w in plan["warnings"]]
        self.assertIn("sensitive_environment_name", codes)
        self.assertIn("short_allowlist_literal", codes)
        # Values are never included in plan output.
        self.assertNotIn("plain", json.dumps(plan))
        self.assertNotIn("prod", json.dumps(plan))

    def test_plan_warns_sensitive_destination_name(self):
        self.write("inputs/app.log", "ok\n")
        data = base_policy(files=[{"source": "inputs/app.log", "as": "config/password.txt"}])
        plan = plan_policy(self.write_policy(data), environ={})
        self.assertTrue(plan["ok"])
        self.assertIn("sensitive_destination_name", [w["code"] for w in plan["warnings"]])

    def test_plan_symlink_source_refused(self):
        real = self.write("inputs/real.log", "hello\n")
        link = self.tmp / "inputs/app.log"
        link.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.symlink(real, link)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks are not permitted on this system")
        plan = plan_policy(self.write_base_policy(), environ={})
        self.assertFalse(plan["ok"])
        self.assertEqual(plan["errors"][0]["code"], "symlink_source")

    def test_example_policy_plans_cleanly(self):
        plan = plan_policy(REPO / "examples/policy.json", environ={})
        self.assertTrue(plan["ok"], plan["errors"])
        self.assertEqual(plan["policy_name"], "acme-checkout-support")
        self.assertEqual(plan["counts"]["ready"], 5)
        self.assertGreaterEqual(plan["counts"]["warnings"], 2)


if __name__ == "__main__":
    unittest.main()
