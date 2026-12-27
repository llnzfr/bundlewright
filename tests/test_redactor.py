import hashlib
import json
import tomllib
import unittest

from bundlewright.redactor import (
    PLACEHOLDER_RE,
    Placeholders,
    RedactionError,
    Redactor,
    allowlist_hashes,
    count_findings,
    key_is_sensitive,
    redact_environment_json,
    scan_residual,
)


def make_redactor(**config):
    base = {"emails": True, "ip_addresses": False, "custom": [], "allowlist": []}
    base.update(config)
    return Redactor({"redaction": base})


class PlaceholderTests(unittest.TestCase):
    def test_format_and_stability(self):
        ph = Placeholders(b"s" * 32)
        one = ph.make("pii.email", "a@example.com")
        two = ph.make("pii.email", "a@example.com")
        self.assertEqual(one, two)
        self.assertRegex(one, PLACEHOLDER_RE)
        self.assertNotEqual(one, ph.make("pii.email", "b@example.com"))
        self.assertNotEqual(one, ph.make("custom.email", "a@example.com"))

    def test_salt_changes_tokens(self):
        one = Placeholders(b"a" * 32).make("pii.email", "a@example.com")
        two = Placeholders(b"b" * 32).make("pii.email", "a@example.com")
        self.assertNotEqual(one, two)

    def test_raw_value_not_derivable_from_placeholder(self):
        raw = "a@example.com"
        token = Placeholders(b"c" * 32).make("pii.email", raw)
        self.assertNotIn(hashlib.sha256(raw.encode()).hexdigest()[:10], token)

    def test_short_salt_rejected(self):
        with self.assertRaises(ValueError):
            Placeholders(b"short")


class KeySensitivityTests(unittest.TestCase):
    def test_sensitive_keys(self):
        for key in ("password", "userPassword", "apiKey", "API_KEY", "db.password", "token",
                    "secret", "signingKey", "client_secret", "Authorization", "credentials",
                    "DB_PASS", "session_id", "x-api-key"):
            self.assertTrue(key_is_sensitive(key), key)

    def test_ordinary_keys(self):
        for key in ("service", "username", "hostname", "retries", "contact", "features", "owner", "status_code", "region"):
            self.assertFalse(key_is_sensitive(key), key)


class BasicPatternTests(unittest.TestCase):
    def setUp(self):
        self.r = make_redactor()

    def redact(self, text, r=None):
        return (r or self.r).redact_text(text)

    def assertNoRaw(self, text, raw):
        self.assertNotIn(raw, text)

    def test_pem_block(self):
        raw = "-----BEGIN RSA PRIVATE KEY-----\nTUlJRW5GQUtF\n-----END RSA PRIVATE KEY-----"
        out, findings = self.redact(f"before\n{raw}\nafter\n")
        self.assertNotIn("TUlJRW5GQUtF", out)
        self.assertIn("before", out)
        self.assertIn("after", out)
        self.assertEqual([f["rule"] for f in findings], ["pem-private-key"])
        self.assertNotIn("TUlJRW5GQUtF", json.dumps(findings))

    def test_jwt(self):
        jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3OCJ9.c2lnbmF0dXJlLWRlbW8"
        out, findings = self.redact(f"Authorization: Bearer {jwt}\n")
        self.assertNoRaw(out, jwt)
        self.assertEqual(findings[0]["class"], "secret.jwt")

    def test_bearer_token(self):
        out, findings = self.redact("Authorization: Bearer tok_abcdef123456\n")
        self.assertIn("Bearer [REDACTED:secret.bearer:", out)
        self.assertNoRaw(out, "tok_abcdef123456")
        self.assertEqual(findings[0]["rule"], "bearer-token")

    def test_basic_auth(self):
        out, findings = self.redact("Authorization: Basic Y2hlY2tvdXQ6ZGVtb3Bhc3M=\n")
        self.assertIn("Basic [REDACTED:secret.basic:", out)
        self.assertNotIn("Y2hlY2tvdXQ6ZGVtb3Bhc3M=", out)
        self.assertEqual(findings[0]["rule"], "basic-auth")

    def test_connection_strings(self):
        for raw in (
            "postgresql://svc:demopass@db.internal:5432/app",
            "mongodb+srv://user:pass@cluster.example/app",
            "redis://:secret@cache:6379/0",
            "mysql://root:secret@127.0.0.1/db",
        ):
            out, findings = self.redact(f"dsn={raw} done\n")
            self.assertNotIn(raw, out)
            self.assertNotIn("demopass", out)
            self.assertNotIn("pass@cluster", out)
            self.assertTrue(any(f["rule"] == "connection-string" for f in findings), raw)

    def test_url_credentials_preserve_shape(self):
        out, findings = self.redact("webhook https://svc:hookpass@hooks.example/path\n")
        self.assertIn("https://svc:[REDACTED:secret.url_credential:", out)
        self.assertIn("@hooks.example/path", out)
        self.assertNotIn("hookpass", out)
        self.assertEqual(findings[0]["rule"], "url-credential")

    def test_provider_keys(self):
        cases = [
            ("sk_live_EXAMPLETOKEN1234567890", "provider-key"),
            ("ghp_EXAMPLEFAKETOKEN1234567890ABCDE", "github-token"),
            ("AKIAIOSFODNN7EXAMPLE", "aws-access-key"),
            ("xoxb-1234567890-abcdefghijkl", "slack-token"),
            ("AIzaSyA1234567890abcdefghijklmnopqrstu", "google-key"),
            ("sk-ant-api03-EXAMPLETOKEN1234567890", "sk-key"),
        ]
        for raw, rule in cases:
            out, findings = self.redact(f"key={raw} end\n")
            self.assertNotIn(raw, out)
            self.assertIn(rule, [f["rule"] for f in findings], raw)

    def test_sensitive_assignments_line_and_inline(self):
        cases = [
            ("password = \"secret-one\"\n", "secret-one"),
            ("export API_TOKEN=abc123456\n", "abc123456"),
            ("db.password: hunter2\n", "hunter2"),
            ("  signingKey: \"value-here\"\n", "value-here"),
            ("config {\"password\": \"inline-secret\", \"ok\": 1}\n", "inline-secret"),
            ("Authorization: Bearer rawtoken123456\n", "rawtoken123456"),
        ]
        for text, raw in cases:
            out, findings = self.redact(text)
            self.assertNotIn(raw, out, text)
            self.assertTrue(findings, text)
            self.assertNotIn(raw, json.dumps(findings))

    def test_assignment_preserves_quotes_for_toml(self):
        text = '[auth]\nsecret = "toml-secret-value"\n'
        out, findings = self.redact(text)
        self.assertNotIn("toml-secret-value", out)
        self.assertIn("secret = \"[REDACTED:secret.assignment:", out)
        parsed = tomllib.loads(out)
        self.assertTrue(parsed["auth"]["secret"].startswith("[REDACTED:"))

    def test_placeholder_is_not_redacted_again(self):
        text = 'password = "[REDACTED:secret.assignment:0123456789]"\n'
        out, findings = self.redact(text)
        self.assertEqual(out, text)
        self.assertEqual(findings, [])

    def test_email_on_by_default_and_off_switch(self):
        out, findings = self.redact("mail alice@example.com now")
        self.assertNotIn("alice@example.com", out)
        self.assertEqual(findings[0]["class"], "pii.email")
        r = make_redactor(emails=False)
        out, findings = self.redact("mail alice@example.com now", r)
        self.assertIn("alice@example.com", out)
        self.assertEqual(findings, [])

    def test_ip_opt_in_and_on(self):
        out, findings = self.redact("host 10.20.30.40\n")
        self.assertIn("10.20.30.40", out)
        self.assertEqual(findings, [])
        out, findings = self.redact("host 10.20.30.40\n", make_redactor(ip_addresses=True))
        self.assertNotIn("10.20.30.40", out)
        self.assertEqual(findings[0]["class"], "network.ipv4")

    def test_home_paths(self):
        for raw in ("/home/alice/work", "C:\\Users\\alice\\work"):
            out, findings = self.redact(f"path {raw} end\n")
            self.assertNotIn("alice", out)
            self.assertEqual(findings[0]["rule"], "home-path")

    def test_custom_rule_runs_first(self):
        r = make_redactor(custom=[{"id": "ticket", "pattern": "T-[0-9]{4}", "class": "ticket.id"}])
        out, findings = self.redact("ticket T-1234", r)
        self.assertEqual(findings[0]["rule"], "custom.ticket")
        self.assertEqual(findings[0]["class"], "ticket.id")
        self.assertNotIn("T-1234", out)

    def test_allowlist_keeps_exact_literal(self):
        r = make_redactor(allowlist=["noreply@acme.example"])
        out, findings = self.redact("keep noreply@acme.example drop alice@example.com", r)
        self.assertIn("noreply@acme.example", out)
        self.assertNotIn("alice@example.com", out)
        self.assertEqual([f["rule"] for f in findings], ["email"])

    def test_allowlist_does_not_match_wider_value(self):
        r = make_redactor(allowlist=["noreply@acme.example"])
        text = "keep noreply@acme.example drop alice@example.com"
        out, _ = self.redact(text, r)
        self.assertIn("noreply@acme.example", out)

    def test_extra_redact_terms(self):
        r = Redactor({"redaction": {"emails": True}}, extra_redact_terms=["Project Falcon", "Falcon"])
        out, findings = self.redact("about Project Falcon and Falcon alone", r)
        self.assertNotIn("Falcon", out)
        self.assertEqual(set(f["rule"] for f in findings), {"manual.term"})
        self.assertEqual(findings[0]["class"], "manual.redact")

    def test_extra_allowlist_overrides_email(self):
        r = Redactor({"redaction": {"emails": True}}, extra_allowlist=["alice@example.com"])
        out, findings = self.redact("alice@example.com", r)
        self.assertEqual(out, "alice@example.com")
        self.assertEqual(findings, [])

    def test_findings_never_contain_secret_values(self):
        secret = "very-secret-token-9137"
        r = make_redactor(custom=[{"id": "thing", "pattern": "very-secret-[a-z]+-[0-9]+", "class": "custom.thing"}])
        out, findings = self.redact(f"secret {secret} and alice@example.com", r)
        self.assertNotIn(secret, out)
        self.assertNotIn(secret, json.dumps(findings))
        self.assertNotIn("alice@example.com", json.dumps(findings))
        self.assertNotIn(secret, findings[0]["placeholder"])

    def test_same_value_same_placeholder_within_bundle(self):
        text = "alice@example.com then alice@example.com"
        out, findings = self.redact(text)
        self.assertEqual(len(findings), 2)
        self.assertEqual(findings[0]["placeholder"], findings[1]["placeholder"])
        self.assertEqual(out.count(findings[0]["placeholder"]), 2)


class YamlTests(unittest.TestCase):
    def test_block_scalar_and_line_values(self):
        text = (
            "service: checkout\n"
            "database:\n"
            "  password: yaml-secret\n"
            "  signingKey: |\n"
            "    block-line-one\n"
            "    block-line-two\n"
            "  user: svc_app\n"
            "notify:\n"
            "  email: sre@example.com\n"
            "  contact: noreply@acme.example\n"
        )
        r = make_redactor(allowlist=["noreply@acme.example"])
        out, findings, notices = r.redact_file(text, "deploy.yaml")
        for raw in ("yaml-secret", "block-line-one", "block-line-two", "sre@example.com"):
            self.assertNotIn(raw, out)
        self.assertIn("svc_app", out)
        self.assertIn("noreply@acme.example", out)
        self.assertIn('signingKey: "[REDACTED:secret.assignment:', out)
        self.assertIn('password: "[REDACTED:secret.assignment:', out)
        self.assertIn("yaml_structural_validation_not_available", notices)
        self.assertIn("sensitive-block", [f["rule"] for f in findings])
        self.assertIn("sensitive-assignment", [f["rule"] for f in findings])


class JsonTests(unittest.TestCase):
    def test_structural_redaction(self):
        doc = {
            "service": "checkout",
            "apiKey": "plain-value",
            "nested": {"password": "nested-secret", "user": "svc"},
            "list": [{"token": "item-token"}],
            "contact": "noreply@acme.example",
            "owner": "owner@example.com",
            "note": "bearer tok_abcdef123456",
        }
        text = json.dumps(doc, indent=2) + "\n"
        r = make_redactor(allowlist=["noreply@acme.example"])
        out, findings, notices = r.redact_file(text, "config.json")
        self.assertEqual(notices, [])
        parsed = json.loads(out)
        self.assertEqual(parsed["service"], "checkout")
        self.assertTrue(parsed["apiKey"].startswith("[REDACTED:secret.structural:"))
        self.assertTrue(parsed["nested"]["password"].startswith("[REDACTED:secret.structural:"))
        self.assertEqual(parsed["nested"]["user"], "svc")
        self.assertTrue(parsed["list"][0]["token"].startswith("[REDACTED:secret.structural:"))
        self.assertEqual(parsed["contact"], "noreply@acme.example")
        self.assertNotIn("owner@example.com", out)
        self.assertNotIn("tok_abcdef123456", out)
        locations = [f["location"] for f in findings]
        self.assertIn("$.apiKey", locations)
        self.assertIn("$.nested.password", locations)
        self.assertIn("$.list[0].token", locations)
        self.assertNotIn("noreply@acme.example", json.dumps(findings))

    def test_structural_sensitive_field_with_object_value(self):
        text = json.dumps({"credentials": {"user": "a", "pass": "b"}}) + "\n"
        out, findings, _ = Redactor({"redaction": {"emails": True}}).redact_file(text, "x.json")
        parsed = json.loads(out)
        self.assertTrue(parsed["credentials"].startswith("[REDACTED:secret.structural:"))
        self.assertEqual(len(findings), 1)

    def test_invalid_json_falls_back_to_text(self):
        text = '{"password": "secret-json", broken'
        r = make_redactor()
        out, findings, notices = r.redact_file(text, "broken.json")
        self.assertNotIn("secret-json", out)
        self.assertIn("json_parse_failed_text_redaction_used", notices)

    def test_jsonl_structural(self):
        lines = [
            json.dumps({"user": "ok", "token": "line-token-one"}),
            json.dumps({"email": "alice@example.com", "password": "line-password"}),
        ]
        text = "\n".join(lines) + "\n"
        r = make_redactor()
        out, findings, notices = r.redact_file(text, "events.jsonl")
        self.assertEqual(notices, [])
        parsed = [json.loads(line) for line in out.splitlines()]
        self.assertEqual(parsed[0]["user"], "ok")
        self.assertTrue(parsed[0]["token"].startswith("[REDACTED:secret.structural:"))
        self.assertNotIn("alice@example.com", out)
        self.assertTrue(parsed[1]["password"].startswith("[REDACTED:secret.structural:"))
        self.assertTrue(all(f["location"].startswith("line ") for f in findings))

    def test_invalid_jsonl_falls_back_to_text(self):
        text = '{"token": "a"}\nnot json password=inline-secret\n'
        out, findings, notices = Redactor({"redaction": {"emails": True}}).redact_file(text, "events.ndjson")
        self.assertNotIn("inline-secret", out)
        self.assertIn("jsonl_parse_failed_text_redaction_used", notices)


class EnvAndTomlTests(unittest.TestCase):
    def test_env_file_redaction(self):
        text = (
            "# comment with alice@example.com\n"
            "APP_MODE=production\n"
            "DB_PASSWORD=env-demo-password\n"
            "API_TOKEN=plain-token\n"
            "DB_PASS=pass-value\n"
            "ADMIN_EMAIL=admin@acme.example\n"
            "SIGNING_KEY=sign-value\n"
        )
        r = make_redactor()
        out, findings, notices = r.redact_file(text, ".env")
        self.assertEqual(notices, [])
        for raw in ("env-demo-password", "plain-token", "pass-value", "admin@acme.example", "sign-value", "alice@example.com"):
            self.assertNotIn(raw, out)
        self.assertIn("APP_MODE=production", out)
        self.assertIn("DB_PASSWORD=[REDACTED:secret.env:", out)
        self.assertEqual(out.count("[REDACTED:secret.env:"), 4)
        self.assertEqual({f["rule"] for f in findings}, {"sensitive-env", "email"})

    def test_toml_valid_after_redaction(self):
        text = '[auth]\nsecret = "toml-demo-secret"\ntoken = "toml-demo-token"\nemail = "a@example.com"\n'
        out, findings, notices = Redactor({"redaction": {"emails": True}}).redact_file(text, "m.toml")
        self.assertEqual(notices, [])
        parsed = tomllib.loads(out)
        self.assertTrue(parsed["auth"]["secret"].startswith("[REDACTED:secret.assignment:"))
        self.assertTrue(parsed["auth"]["token"].startswith("[REDACTED:secret.assignment:"))
        self.assertNotIn("toml-demo-secret", out)
        self.assertTrue(parsed["auth"]["email"].startswith("[REDACTED:pii.email:"))

    def test_toml_invalid_input_notice(self):
        out, findings, notices = Redactor({"redaction": {"emails": True}}).redact_file("secret = [oops\n", "bad.toml")
        self.assertIn("toml_parse_failed_text_redaction_used", notices)

    def test_environment_json(self):
        raw = json.dumps({
            "APP_MODE": "production",
            "API_TOKEN": "plain-token-value",
            "MISSING": "<UNSET>",
            "ADMIN_EMAIL": "admin@example.com",
            "CONTACT": "noreply@acme.example",
        })
        r = make_redactor(allowlist=["noreply@acme.example"])
        out, findings = redact_environment_json(raw, r)
        parsed = json.loads(out)
        self.assertEqual(parsed["APP_MODE"], "production")
        self.assertTrue(parsed["API_TOKEN"].startswith("[REDACTED:secret.env:"))
        self.assertEqual(parsed["MISSING"], "<UNSET>")
        self.assertNotIn("admin@example.com", out)
        self.assertEqual(parsed["CONTACT"], "noreply@acme.example")
        self.assertEqual({f["class"] for f in findings}, {"secret.env", "pii.email"})
        self.assertIn("$.API_TOKEN", [f["location"] for f in findings])


class FindingHelpersTests(unittest.TestCase):
    def test_count_findings(self):
        findings = [
            {"rule": "email", "class": "pii.email"},
            {"rule": "email", "class": "pii.email"},
            {"rule": "jwt", "class": "secret.jwt"},
        ]
        classes, rules = count_findings(findings)
        self.assertEqual(classes, {"pii.email": 2, "secret.jwt": 1})
        self.assertEqual(rules, {"email": 2, "jwt": 1})

    def test_allowlist_hashes(self):
        hashes = allowlist_hashes(["a@example.com", "b@example.com", "a@example.com"])
        self.assertEqual(len(hashes), 2)
        self.assertIn(hashlib.sha256(b"a@example.com").hexdigest(), hashes)


class ResidualScanTests(unittest.TestCase):
    def test_detects_raw_leaks_without_values(self):
        secret = "sk_live_EXAMPLETOKEN123456"
        text = f"email alice@example.com password=hunter2 {secret}\n"
        found = scan_residual(text, emails=True, ip_addresses=False)
        classes = {f["class"] for f in found}
        self.assertIn("pii.email", classes)
        self.assertIn("secret.assignment", classes)
        self.assertIn("secret.api_key", classes)
        self.assertNotIn(secret, json.dumps(found))
        self.assertNotIn("alice@example.com", json.dumps(found))
        self.assertTrue(all(isinstance(f["line"], int) for f in found))

    def test_clean_placeholders_and_sentinel(self):
        text = (
            'password = "[REDACTED:secret.assignment:0123456789]"\n'
            '{"apiKey": "<UNSET>"}\n'
            "contact [REDACTED:pii.email:0123456789]\n"
        )
        self.assertEqual(scan_residual(text, emails=True, ip_addresses=False), [])

    def test_allowlisted_email_is_not_residual(self):
        text = "keep noreply@acme.example\n"
        self.assertEqual(scan_residual(text, emails=True, ip_addresses=False, allowlist_hashes_=set(allowlist_hashes(["noreply@acme.example"]))), [])
        found = scan_residual(text, emails=True, ip_addresses=False)
        self.assertEqual([f["rule"] for f in found], ["email"])

    def test_ip_switch(self):
        self.assertEqual(scan_residual("host 10.0.0.1", emails=True, ip_addresses=False), [])
        found = scan_residual("host 10.0.0.1", emails=True, ip_addresses=True)
        self.assertEqual(found[0]["rule"], "ipv4")

    def test_environment_secret_looking_line(self):
        raw = '{\n  "OPENAI_API_KEY": "plain-value"\n}\n'
        found = scan_residual(raw, emails=True, ip_addresses=False)
        self.assertTrue(found)


if __name__ == "__main__":
    unittest.main()
