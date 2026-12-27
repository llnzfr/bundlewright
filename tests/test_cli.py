import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

try:
    from .helpers import TempCase, base_policy
except ImportError:  # unittest discover -s tests
    from helpers import TempCase, base_policy

from bundlewright import cli
from bundlewright.collect import stage_policy
from bundlewright.policy import load_policy
from bundlewright.session import acknowledge, load_session, set_decision

REPO = Path(__file__).resolve().parent.parent


class CliTests(TempCase):
    def run_cli(self, argv):
        out = io.StringIO()
        err = io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = cli.main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_version_and_missing_command(self):
        out = io.StringIO()
        with redirect_stdout(out), self.assertRaises(SystemExit) as ctx:
            cli.main(["--version"])
        self.assertEqual(ctx.exception.code, 0)
        self.assertIn("bundlewright 1.0.0 (llnzfr)", out.getvalue())
        err = io.StringIO()
        with redirect_stderr(err), self.assertRaises(SystemExit) as ctx:
            cli.main([])
        self.assertEqual(ctx.exception.code, 2)

    def test_init_and_overwrite_refusal(self):
        target = self.tmp / "nested/dir/policy.json"
        code, out, err = self.run_cli(["init", "--out", str(target)])
        self.assertEqual(code, 0)
        self.assertIn("Wrote starter policy", out)
        policy = load_policy(target)
        self.assertEqual(policy["bundle"]["name"], "support-bundle")
        code, out, err = self.run_cli(["init", "--out", str(target)])
        self.assertEqual(code, 2)
        self.assertIn("refusing to overwrite", err)

    def test_plan_example_human_and_json(self):
        example = REPO / "examples/policy.json"
        code, out, err = self.run_cli(["plan", str(example)])
        self.assertEqual(code, 0, err)
        self.assertIn("Plan: OK", out)
        self.assertIn("acme-checkout-support", out)
        self.assertIn("metadata only", out)
        self.assertIn("value will be redacted", out)
        code, out, err = self.run_cli(["plan", str(example), "--json"])
        self.assertEqual(code, 0)
        plan = json.loads(out)
        self.assertTrue(plan["ok"])
        self.assertEqual(plan["counts"]["ready"], 5)
        self.assertEqual(plan["watermark"], "llnzfr")

    def test_plan_blocked_and_invalid(self):
        policy = self.write_base_policy()
        code, out, err = self.run_cli(["plan", str(policy)])
        self.assertEqual(code, 1)
        self.assertIn("Plan: BLOCKED", out)
        self.assertIn("ERROR missing_file", out)
        bad = self.write("bad.json", "{oops")
        code, out, err = self.run_cli(["plan", str(bad)])
        self.assertEqual(code, 2)
        self.assertIn("ERROR:", err)

    def test_stage_status_package_verify_flow(self):
        policy = self.build_sample()
        session_dir = self.tmp / "session"
        code, out, err = self.run_cli(["stage", str(policy), "--session", str(session_dir)])
        self.assertEqual(code, 0, err)
        self.assertIn("Staged bundle 'acme-support'", out)
        self.assertIn("NEVER enter the bundle", out)
        self.assertIn("bundlewright serve", out)
        code, out, err = self.run_cli(["stage", str(policy), "--session", str(session_dir), "--json"])
        self.assertEqual(code, 1)
        self.assertIn("not empty", err)
        # Status before ack.
        code, out, err = self.run_cli(["status", str(session_dir)])
        self.assertEqual(code, 0, err)
        self.assertIn("Review: LOCKED", out)
        self.assertIn("Next: bundlewright serve", out)
        # Package before ack fails.
        out_zip = self.tmp / "support.bundle.zip"
        code, out, err = self.run_cli(["package", str(session_dir), "--out", str(out_zip)])
        self.assertEqual(code, 1)
        self.assertIn("review has not been acknowledged", err)
        self.assertFalse(out_zip.exists())
        # Acknowledge and package.
        session = load_session(session_dir)
        acknowledge(session_dir, session, "Ada CLI")
        code, out, err = self.run_cli(["status", str(session_dir), "--json"])
        self.assertEqual(code, 0)
        status = json.loads(out)
        self.assertTrue(status["reviewed"])
        self.assertEqual(status["reviewer"], "Ada CLI")
        code, out, err = self.run_cli(["package", str(session_dir), "--out", str(out_zip)])
        self.assertEqual(code, 0, err)
        self.assertIn("Packaged bundle:", out)
        self.assertIn("SHA-256:", out)
        self.assertIn("Verify before sending", out)
        self.assertTrue(out_zip.is_file())
        sidecar = Path(str(out_zip) + ".sha256")
        self.assertTrue(sidecar.is_file())
        # Verify human and JSON.
        code, out, err = self.run_cli(["verify", str(out_zip), "--checksum", str(sidecar)])
        self.assertEqual(code, 0, err)
        self.assertIn("VERIFIED", out)
        self.assertIn("Sender digest: matched", out)
        code, out, err = self.run_cli(["verify", str(out_zip), "--checksum", str(sidecar), "--json"])
        self.assertEqual(code, 0)
        report = json.loads(out)
        self.assertTrue(report["ok"])
        self.assertEqual(report["sender_digest"]["status"], "matched")
        # Package again with JSON output.
        out_json = self.tmp / "second.bundle.zip"
        code, out, err = self.run_cli(["package", str(session_dir), "--out", str(out_json), "--json"])
        self.assertEqual(code, 0, err)
        result = json.loads(out)
        self.assertTrue(result["ok"])
        self.assertEqual(result["files"], 6)
        self.assertEqual(result["reviewer"], "Ada CLI")
        # Changing a decision locks packaging again.
        set_decision(session_dir, session, "files/logs/app.log", "exclude")
        code, out, err = self.run_cli(["package", str(session_dir), "--out", str(self.tmp / "third.zip")])
        self.assertEqual(code, 1)
        self.assertIn("stale", err.lower()) if "stale" in err.lower() else self.assertIn("not been acknowledged", err)

    def test_stage_human_and_json_outputs(self):
        policy = self.build_sample()
        session_dir = self.tmp / "s-json"
        code, out, err = self.run_cli(["stage", str(policy), "--session", str(session_dir), "--json"])
        self.assertEqual(code, 0, err)
        summary = json.loads(out)
        self.assertEqual(summary["counts"]["files_total"], 6)
        self.assertEqual(summary["bundle"]["name"], "acme-support")
        self.assertFalse(summary["reviewed"])

    def test_stage_failures_exit_codes(self):
        self.write("inputs/app.log", b"bin\x00data")
        binary_policy = self.write_base_policy()
        code, out, err = self.run_cli(["stage", str(binary_policy), "--session", str(self.tmp / "s1")])
        self.assertEqual(code, 1)
        self.assertIn("binary_file", err)
        self.assertFalse((self.tmp / "s1").exists())
        bad = self.write("bad-policy.json", '{"schema_version": 1}')
        code, out, err = self.run_cli(["stage", str(bad), "--session", str(self.tmp / "s2")])
        self.assertEqual(code, 2)
        self.assertIn("ERROR:", err)
        self.assertFalse((self.tmp / "s2").exists())

    def test_status_missing_session_is_usage_error(self):
        code, out, err = self.run_cli(["status", str(self.tmp / "missing")])
        self.assertEqual(code, 2)
        self.assertIn("session not found", err)

    def test_verify_failure_paths(self):
        session, session_dir = self.stage_sample()
        acknowledge(session_dir, session, "Ada")
        out_zip = self.tmp / "bundle.zip"
        code, _, err = self.run_cli(["package", str(session_dir), "--out", str(out_zip)])
        self.assertEqual(code, 0, err)
        wrong = self.tmp / "wrong.sha256"
        wrong.write_text("0" * 64 + "  bundle.zip\n", encoding="utf-8")
        code, out, err = self.run_cli(["verify", str(out_zip), "--checksum", str(wrong)])
        self.assertEqual(code, 1)
        self.assertIn("VERIFICATION FAILED", out)
        self.assertIn("sender_digest_mismatch", out)
        self.assertIn("Sender digest: mismatch", out)
        code, out, err = self.run_cli(["verify", str(out_zip), "--checksum", str(wrong), "--json"])
        self.assertEqual(code, 1)
        report = json.loads(out)
        self.assertFalse(report["ok"])
        code, out, err = self.run_cli(["verify", str(self.tmp / "missing.zip")])
        self.assertEqual(code, 2)
        self.assertIn("cannot read bundle", err)
        code, out, err = self.run_cli(["verify", str(out_zip), "--checksum", str(self.tmp / "missing.sha256")])
        self.assertEqual(code, 2)
        self.assertIn("cannot read checksum", err)
        not_zip = self.write("notzip.zip", "hello")
        code, out, err = self.run_cli(["verify", str(not_zip)])
        self.assertEqual(code, 1)
        self.assertIn("invalid_zip", out)

    def test_serve_prints_tokenized_url_and_stops_on_interrupt(self):
        closed = []
        fake = SimpleNamespace(
            server_address=("127.0.0.1", 9999),
            state=SimpleNamespace(token="tok-abc"),
            serve_forever=lambda: (_ for _ in ()).throw(KeyboardInterrupt()),
            server_close=lambda: closed.append(True),
        )
        with mock.patch("bundlewright.cli.make_workbench_server", return_value=fake) as factory:
            code, out, err = self.run_cli(["serve", "some-session", "--port", "9999"])
        self.assertEqual(code, 0)
        factory.assert_called_once_with("some-session", host="127.0.0.1", port=9999)
        self.assertIn("http://127.0.0.1:9999/?token=tok-abc", out)
        self.assertIn("Workbench stopped.", out)
        self.assertEqual(err, "")
        self.assertTrue(closed)

    def test_serve_warns_for_non_loopback_host(self):
        fake = SimpleNamespace(
            server_address=("0.0.0.0", 9999),
            state=SimpleNamespace(token="tok-xyz"),
            serve_forever=lambda: None,
            server_close=lambda: None,
        )
        with mock.patch("bundlewright.cli.make_workbench_server", return_value=fake):
            code, out, err = self.run_cli(["serve", "some-session", "--host", "0.0.0.0"])
        self.assertEqual(code, 0)
        self.assertIn("http://127.0.0.1:9999/?token=tok-xyz", out)
        self.assertIn("WARNING", err)


if __name__ == "__main__":
    unittest.main()
