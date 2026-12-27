import http.client
import json
import socket
import threading
import unittest
from types import SimpleNamespace
from unittest import mock
from urllib.parse import quote

try:
    from .helpers import TempCase, zip_members
except ImportError:  # unittest discover -s tests
    from helpers import TempCase, zip_members

from bundlewright.collect import stage_policy
from bundlewright.session import ReviewRequired, load_session, package_session, read_ack
from bundlewright.verify import verify_bundle
from bundlewright.workbench import make_workbench_server, workbench_url

TOKEN = "workbench-test-token-123"


class WorkbenchTests(TempCase):
    def start_server(self, session_dir, token=TOKEN):
        server = make_workbench_server(session_dir, host="127.0.0.1", port=0, token=token)
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 2)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return server

    def request(self, server, method, path, *, body=None, raw_body=None, token=TOKEN, header_token=None, auth=True):
        port = server.server_address[1]
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        headers = {}
        payload = None
        if raw_body is not None:
            payload = raw_body
            headers["Content-Type"] = "application/json"
        elif body is not None:
            payload = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if header_token is not None:
            headers["X-Bundlewright-Token"] = header_token
        url = path
        if auth and token is not None:
            sep = "&" if "?" in path else "?"
            url = f"{path}{sep}token={quote(token, safe='')}"
        conn.request(method, url, body=payload, headers=headers)
        resp = conn.getresponse()
        data = resp.read()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        status = resp.status
        conn.close()
        try:
            parsed = json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            parsed = None
        return status, resp_headers, data, parsed

    def test_health_and_unknown_routes(self):
        _, session_dir = self.stage_sample()
        server = self.start_server(session_dir)
        status, headers, data, parsed = self.request(server, "GET", "/health", auth=False)
        self.assertEqual(status, 200)
        self.assertTrue(parsed["ok"])
        self.assertEqual(parsed["version"], "1.0.0")
        status, _, _, _ = self.request(server, "OPTIONS", "/api/session")
        self.assertEqual(status, 405)
        status, _, _, _ = self.request(server, "GET", "/api/unknown")
        self.assertEqual(status, 404)

    def test_ui_requires_token_and_sets_security_headers(self):
        _, session_dir = self.stage_sample()
        server = self.start_server(session_dir)
        status, headers, data, _ = self.request(server, "GET", "/", token=None, auth=False)
        self.assertEqual(status, 403)
        self.assertIn(b"403", data)
        status, _, _, _ = self.request(server, "GET", "/", token="wrong-token")
        self.assertEqual(status, 403)
        status, headers, data, _ = self.request(server, "GET", "/")
        self.assertEqual(status, 200)
        self.assertIn(b"bundlewright", data)
        self.assertIn(b"Reviewer acknowledgement", data)
        self.assertIn(b"Original (local only)", data)
        html = data.decode("utf-8")
        self.assertNotIn("alice@example.com", html)
        self.assertNotIn(TOKEN, html)
        self.assertEqual(headers["cache-control"], "no-store")
        self.assertEqual(headers["x-content-type-options"], "nosniff")
        self.assertEqual(headers["x-frame-options"], "DENY")
        self.assertEqual(headers["referrer-policy"], "no-referrer")
        csp = headers["content-security-policy"]
        self.assertIn("default-src 'none'", csp)
        self.assertIn("frame-ancestors 'none'", csp)
        self.assertIn("connect-src 'self'", csp)
        self.assertEqual(headers["content-type"], "text/html; charset=utf-8")

    def test_api_session_and_file_token_variants(self):
        _, session_dir = self.stage_sample()
        server = self.start_server(session_dir)
        status, _, _, _ = self.request(server, "GET", "/api/session", auth=False, token=None)
        self.assertEqual(status, 403)
        status, _, _, parsed = self.request(server, "GET", "/api/session")
        self.assertEqual(status, 200)
        self.assertEqual(parsed["bundle"]["name"], "acme-support")
        self.assertEqual(parsed["counts"]["files_total"], 6)
        self.assertFalse(parsed["reviewed"])
        self.assertNotIn("original_text", json.dumps(parsed))
        status, _, _, parsed_header = self.request(server, "GET", "/api/session", auth=False, token=None, header_token=TOKEN)
        self.assertEqual(status, 200)
        self.assertEqual(parsed_header["fingerprint"], parsed["fingerprint"])
        status, _, _, _ = self.request(server, "GET", "/api/file", token=TOKEN)
        self.assertEqual(status, 400)
        status, _, _, _ = self.request(server, "GET", "/api/file?path=files/nope.log")
        self.assertEqual(status, 404)
        path = quote("files/logs/app.log", safe="")
        status, _, _, file_data = self.request(server, "GET", f"/api/file?path={path}")
        self.assertEqual(status, 200)
        self.assertIn("alice@example.com", file_data["original_text"])
        self.assertNotIn("alice@example.com", file_data["redacted_text"])
        self.assertIn("[REDACTED:pii.email:", file_data["redacted_text"])
        self.assertEqual(file_data["decision"], "include")
        self.assertTrue(file_data["findings"])
        self.assertNotIn("app-demo-password", json.dumps(file_data["findings"]))
        # Access by destination alias also works.
        status, _, _, alias = self.request(server, "GET", "/api/file?path=logs/app.log")
        self.assertEqual(status, 200)
        self.assertEqual(alias["path"], "files/logs/app.log")

    def test_post_requires_token_and_valid_json(self):
        _, session_dir = self.stage_sample()
        server = self.start_server(session_dir)
        body = {"path": "files/logs/app.log", "decision": "exclude"}
        status, _, _, _ = self.request(server, "POST", "/api/decision", body=body, token=None, auth=False)
        self.assertEqual(status, 403)
        status, _, _, _ = self.request(server, "POST", "/api/decision", body=body, token="wrong")
        self.assertEqual(status, 403)
        status, _, _, parsed = self.request(server, "POST", "/api/decision", raw_body=b"{not json")
        self.assertEqual(status, 400)
        self.assertFalse(parsed["ok"])
        status, _, _, _ = self.request(server, "POST", "/api/decision", raw_body=b"[]")
        self.assertEqual(status, 400)
        status, _, _, _ = self.request(server, "POST", "/api/unknown", body={})
        self.assertEqual(status, 404)
        status, _, _, _ = self.request(server, "POST", "/api/decision", body={"path": "files/logs/app.log", "decision": "maybe"})
        self.assertEqual(status, 400)
        status, _, _, _ = self.request(server, "POST", "/api/decision", body={"path": "files/nope", "decision": "exclude"})
        self.assertEqual(status, 400)
        status, _, _, _ = self.request(server, "PUT", "/api/decision", body=body)
        self.assertEqual(status, 405)

    def test_oversized_body_rejected_without_reading(self):
        _, session_dir = self.stage_sample()
        server = self.start_server(session_dir)
        port = server.server_address[1]
        sock = socket.create_connection(("127.0.0.1", port), timeout=5)
        try:
            request_bytes = (
                f"POST /api/ack?token={TOKEN} HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                "Content-Type: application/json\r\nContent-Length: 999999\r\n\r\n"
            ).encode("ascii")
            sock.sendall(request_bytes)
            chunks = []
            while True:
                try:
                    chunk = sock.recv(4096)
                except socket.timeout:
                    break
                if not chunk:
                    break
                chunks.append(chunk)
            response = b"".join(chunks)
        finally:
            sock.close()
        self.assertIn(b" 413 ", response)
        self.assertIn(b"exceeds", response)

    def test_decision_flow_and_ack_invalidation(self):
        session, session_dir = self.stage_sample()
        server = self.start_server(session_dir)
        status, _, _, parsed = self.request(server, "POST", "/api/ack", body={"reviewer": "Ada", "confirm": True})
        self.assertEqual(status, 200)
        self.assertTrue(parsed["ok"])
        self.assertTrue(parsed["summary"]["reviewed"])
        self.assertIsNotNone(read_ack(session_dir))
        status, _, _, parsed = self.request(server, "POST", "/api/decision", body={"path": "files/logs/app.log", "decision": "exclude"})
        self.assertEqual(status, 200)
        summary = parsed["summary"]
        self.assertFalse(summary["reviewed"])
        self.assertEqual(summary["counts"]["files_excluded"], 1)
        self.assertEqual(summary["counts"]["files_included"], 5)
        self.assertIsNone(read_ack(session_dir))
        with self.assertRaises(ReviewRequired):
            package_session(session_dir, self.tmp / "blocked.zip")
        self.assertFalse((self.tmp / "blocked.zip").exists())
        # Re-acknowledge and package with the exclusion applied.
        status, _, _, parsed = self.request(server, "POST", "/api/ack", body={"reviewer": "Ada", "confirm": True})
        self.assertEqual(status, 200)
        result = package_session(session_dir, self.tmp / "ok.zip")
        self.assertEqual(result["files"], 5)
        self.assertEqual(result["excluded"], ["files/logs/app.log"])
        self.assertTrue(verify_bundle(result["bundle"])["ok"])
        # Include it again through the API.
        status, _, _, parsed = self.request(server, "POST", "/api/decision", body={"path": "files/logs/app.log", "decision": "include"})
        self.assertEqual(status, 200)
        self.assertEqual(parsed["summary"]["counts"]["files_included"], 6)
        self.assertFalse(parsed["summary"]["reviewed"])

    def test_ack_validation(self):
        _, session_dir = self.stage_sample()
        server = self.start_server(session_dir)
        for body in (
            {"reviewer": "Ada", "confirm": False},
            {"reviewer": "Ada"},
            {"reviewer": "", "confirm": True},
            {"reviewer": "   ", "confirm": True},
            {"reviewer": "a\nb", "confirm": True},
            {"confirm": True},
            {"reviewer": "x" * 121, "confirm": True},
        ):
            status, _, _, parsed = self.request(server, "POST", "/api/ack", body=body)
            self.assertEqual(status, 400, body)
            self.assertFalse(parsed["ok"])
        self.assertIsNone(read_ack(session_dir))

    def test_override_keep_flow_and_package(self):
        session, session_dir = self.stage_sample()
        server = self.start_server(session_dir)
        status, _, _, parsed = self.request(server, "POST", "/api/override", body={"action": "keep", "literal": "alice@example.com"})
        self.assertEqual(status, 200)
        self.assertTrue(parsed["changed"])
        summary = parsed["summary"]
        self.assertEqual(summary["overrides"]["keep"], ["alice@example.com"])
        self.assertEqual(summary["counts"]["override_keep"], 1)
        self.assertEqual(summary["overrides"]["base_allowlist"], ["noreply@acme.example"])
        status, _, _, file_data = self.request(server, "GET", "/api/file?path=files/logs/app.log")
        self.assertIn("alice@example.com", file_data["redacted_text"])
        self.assertEqual(sum(1 for f in file_data["findings"] if f["rule"] == "email"), 0)
        # Repeating is a no-op.
        status, _, _, parsed = self.request(server, "POST", "/api/override", body={"action": "keep", "literal": "alice@example.com"})
        self.assertEqual(status, 200)
        self.assertFalse(parsed["changed"])
        # Acknowledge and package: residual scan must accept the allowlisted email.
        self.request(server, "POST", "/api/ack", body={"reviewer": "Ada", "confirm": True})
        result = package_session(session_dir, self.tmp / "keep.zip")
        members = zip_members(result["bundle"])
        self.assertIn("alice@example.com", members["files/logs/app.log"].decode("utf-8"))
        self.assertTrue(verify_bundle(result["bundle"], result["sidecar"])["ok"])
        # Un-keep restores redaction and invalidates ack.
        status, _, _, parsed = self.request(server, "POST", "/api/override", body={"action": "unkeep", "literal": "alice@example.com"})
        self.assertEqual(status, 200)
        self.assertTrue(parsed["changed"])
        self.assertEqual(parsed["summary"]["overrides"]["keep"], [])
        self.assertFalse(parsed["summary"]["reviewed"])
        self.assertIsNone(read_ack(session_dir))
        status, _, _, file_data = self.request(server, "GET", "/api/file?path=files/logs/app.log")
        self.assertNotIn("alice@example.com", file_data["redacted_text"])

    def test_override_redact_flow_and_errors(self):
        _, session_dir = self.stage_sample()
        server = self.start_server(session_dir)
        status, _, _, parsed = self.request(server, "POST", "/api/override", body={"action": "redact", "literal": "PROJECT-FALCON-77"})
        self.assertEqual(status, 200)
        self.assertTrue(parsed["changed"])
        self.assertEqual(parsed["summary"]["overrides"]["redact_terms"], ["PROJECT-FALCON-77"])
        status, _, _, file_data = self.request(server, "GET", "/api/file?path=files/logs/app.log")
        self.assertNotIn("PROJECT-FALCON-77", file_data["redacted_text"])
        self.assertIn("[REDACTED:manual.redact:", file_data["redacted_text"])
        self.assertIn("manual.term", [f["rule"] for f in file_data["findings"]])
        # Conflict: keep while marked for redaction.
        status, _, _, parsed = self.request(server, "POST", "/api/override", body={"action": "keep", "literal": "PROJECT-FALCON-77"})
        self.assertEqual(status, 400)
        self.assertIn("currently marked for redaction", parsed["error"])
        # Unredact removes the override.
        status, _, _, parsed = self.request(server, "POST", "/api/override", body={"action": "unredact", "literal": "PROJECT-FALCON-77"})
        self.assertEqual(status, 200)
        self.assertTrue(parsed["changed"])
        self.assertEqual(parsed["summary"]["overrides"]["redact_terms"], [])
        status, _, _, file_data = self.request(server, "GET", "/api/file?path=files/logs/app.log")
        self.assertIn("PROJECT-FALCON-77", file_data["redacted_text"])
        # Base allowlist cannot be removed through the workbench.
        status, _, _, parsed = self.request(server, "POST", "/api/override", body={"action": "unkeep", "literal": "noreply@acme.example"})
        self.assertEqual(status, 400)
        self.assertIn("policy allowlist", parsed["error"])
        # Validation errors.
        for body in (
            {"action": "keep", "literal": "x"},
            {"action": "keep", "literal": " x"},
            {"action": "keep", "literal": "a\nb"},
            {"action": "keep", "literal": "[REDACTED:pii.email:0123456789]"},
            {"action": "bogus", "literal": "valid-literal"},
            {"action": "keep"},
            {"action": "keep", "literal": 5},
        ):
            status, _, _, parsed = self.request(server, "POST", "/api/override", body=body)
            self.assertEqual(status, 400, body)
            self.assertFalse(parsed["ok"])

    def test_session_persists_across_restart(self):
        session, session_dir = self.stage_sample()
        server = self.start_server(session_dir, token="first-token")
        self.request(server, "POST", "/api/decision", body={"path": "files/config/config.json", "decision": "exclude"}, token="first-token")
        self.request(server, "POST", "/api/ack", body={"reviewer": "Ada", "confirm": True}, token="first-token")
        server.shutdown()
        server.server_close()
        reloaded = load_session(session_dir)
        self.assertEqual(next(e for e in reloaded["files"] if e["path"] == "files/config/config.json")["decision"], "exclude")
        second = self.start_server(session_dir, token="second-token")
        status, _, _, parsed = self.request(second, "GET", "/api/session", token="second-token")
        self.assertEqual(status, 200)
        self.assertTrue(parsed["reviewed"])
        self.assertEqual(parsed["counts"]["files_excluded"], 1)
        status, _, _, _ = self.request(second, "GET", "/api/session", token="first-token")
        self.assertEqual(status, 403)

    def test_token_is_not_written_to_session(self):
        _, session_dir = self.stage_sample()
        self.start_server(session_dir, token="unique-secret-token-xyz")
        self.assertNotIn("unique-secret-token-xyz", (session_dir / "session.json").read_text(encoding="utf-8"))

    def test_workbench_url_helper(self):
        server = SimpleNamespace(server_address=("127.0.0.1", 8788), state=SimpleNamespace(token="a b/c"))
        self.assertEqual(workbench_url(server, "127.0.0.1"), "http://127.0.0.1:8788/?token=a%20b%2Fc")
        self.assertEqual(workbench_url(server, "0.0.0.0"), "http://127.0.0.1:8788/?token=a%20b%2Fc")
        self.assertEqual(workbench_url(server, "::1"), "http://[::1]:8788/?token=a%20b%2Fc")


if __name__ == "__main__":
    unittest.main()
