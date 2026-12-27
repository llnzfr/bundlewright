"""Local HTTP review workbench (loopback by default, token-protected)."""

from __future__ import annotations

import json
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, quote, urlsplit

from . import __version__
from .session import (
    SessionError,
    acknowledge,
    load_session,
    override_literal,
    session_summary,
    set_decision,
)
from .ui import WORKBENCH_HTML

MAX_BODY_BYTES = 65536
_SECURITY_HEADERS = {
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
    "Content-Security-Policy": (
        "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
        "connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    ),
}


class WorkbenchState:
    def __init__(self, session_dir: str | Path, token: str | None = None):
        self.session_dir = Path(session_dir)
        self.session = load_session(self.session_dir)
        self.lock = threading.RLock()
        self.token = token or secrets.token_urlsafe(24)


class WorkbenchHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class WorkbenchHandler(BaseHTTPRequestHandler):
    server_version = f"bundlewright-workbench/{__version__}"
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):  # noqa: A003 - quiet local server
        pass

    @property
    def state(self) -> WorkbenchState:
        return self.server.state  # type: ignore[attr-defined]

    def _send_bytes(self, code: int, body: bytes, content_type: str):
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        for key, value in _SECURITY_HEADERS.items():
            self.send_header(key, value)
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True
        if self.command != "HEAD":
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass

    def _send_json(self, code: int, payload: dict):
        self._send_bytes(code, json.dumps(payload, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8")

    def _send_text(self, code: int, text: str, content_type: str = "text/plain; charset=utf-8"):
        self._send_bytes(code, text.encode("utf-8"), content_type)

    def _error(self, code: int, message: str, *, html: bool = False):
        if html:
            self._send_bytes(
                code,
                f"<!doctype html><meta charset='utf-8'><title>bundlewright</title><body style='font-family:sans-serif;padding:2rem'><h1>403</h1><p>{message}</p></body>".encode("utf-8"),
                "text/html; charset=utf-8",
            )
        else:
            self._send_json(code, {"ok": False, "error": message})

    def _authorized(self, query: dict) -> bool:
        supplied = (query.get("token") or [None])[0]
        if not supplied:
            supplied = self.headers.get("X-Bundlewright-Token")
        if not isinstance(supplied, str):
            return False
        return secrets.compare_digest(supplied, self.state.token)

    def _query(self):
        parsed = urlsplit(self.path)
        return parsed.path, parse_qs(parsed.query)

    def _drain_body(self) -> None:
        """Consume a small request body before an early error response.

        Closing a connection with unread request bytes can reset the socket on
        Windows, hiding the 403/404 status from the client.
        """
        raw_len = self.headers.get("Content-Length")
        if raw_len is None:
            return
        try:
            length = int(raw_len)
        except ValueError:
            return
        if 0 <= length <= MAX_BODY_BYTES:
            try:
                self.rfile.read(length)
            except OSError:
                pass

    def _read_json(self) -> dict | None:
        raw_len = self.headers.get("Content-Length")
        if raw_len is None:
            self._error(411, "Content-Length is required")
            return None
        try:
            length = int(raw_len)
        except ValueError:
            self._error(400, "invalid Content-Length")
            return None
        if length < 0 or length > MAX_BODY_BYTES:
            self._error(413, f"request body exceeds {MAX_BODY_BYTES} bytes")
            return None
        body = self.rfile.read(length)
        try:
            data = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._error(400, "request body must be valid UTF-8 JSON")
            return None
        if not isinstance(data, dict):
            self._error(400, "request body must be a JSON object")
            return None
        return data

    def do_GET(self):  # noqa: N802
        path, query = self._query()
        if path == "/health":
            self._send_json(200, {"ok": True, "service": "bundlewright-workbench", "version": __version__})
            return
        if path == "/favicon.ico":
            self._send_bytes(204, b"", "image/x-icon")
            return
        if not self._authorized(query):
            self._error(403, "Missing or invalid workbench token. Open the tokenized URL printed by 'bundlewright serve'.", html=(path == "/"))
            return
        if path == "/":
            self._send_text(200, WORKBENCH_HTML, "text/html; charset=utf-8")
            return
        if path == "/api/session":
            with self.state.lock:
                summary = session_summary(self.state.session_dir, self.state.session)
            self._send_json(200, summary)
            return
        if path == "/api/file":
            wanted = (query.get("path") or [None])[0]
            if not wanted:
                self._error(400, "path query parameter is required")
                return
            with self.state.lock:
                entry = next((e for e in self.state.session["files"] if e["path"] == wanted or e["dest"] == wanted), None)
                if entry is None:
                    self._error(404, "file not found in this session")
                    return
                payload = {
                    "path": entry["path"],
                    "dest": entry["dest"],
                    "source": entry["source"],
                    "kind": entry["kind"],
                    "decision": entry["decision"],
                    "original_text": entry["original_text"],
                    "redacted_text": entry["redacted_text"],
                    "original_sha256": entry["original_sha256"],
                    "original_size": entry["original_size"],
                    "redacted_sha256": entry["redacted_sha256"],
                    "redacted_size": entry["redacted_size"],
                    "findings": entry["findings"],
                    "classes": entry["classes"],
                    "rules": entry["rules"],
                    "notices": entry["notices"],
                }
            self._send_json(200, payload)
            return
        self._error(404, "not found")

    def do_POST(self):  # noqa: N802
        path, query = self._query()
        if not self._authorized(query):
            self._drain_body()
            self._error(403, "Missing or invalid workbench token")
            return
        if path not in ("/api/decision", "/api/override", "/api/ack"):
            self._drain_body()
            self._error(404, "not found")
            return
        body = self._read_json()
        if body is None:
            return
        try:
            with self.state.lock:
                if path == "/api/decision":
                    file_path = body.get("path")
                    decision = body.get("decision")
                    if not isinstance(file_path, str) or not isinstance(decision, str):
                        raise SessionError("path and decision are required")
                    set_decision(self.state.session_dir, self.state.session, file_path, decision)
                    summary = session_summary(self.state.session_dir, self.state.session)
                    self._send_json(200, {"ok": True, "summary": summary})
                    return
                if path == "/api/override":
                    action = body.get("action")
                    literal = body.get("literal")
                    if not isinstance(action, str) or not isinstance(literal, str):
                        raise SessionError("action and literal are required")
                    _, changed = override_literal(self.state.session_dir, self.state.session, action, literal)
                    summary = session_summary(self.state.session_dir, self.state.session)
                    self._send_json(200, {"ok": True, "changed": changed, "summary": summary})
                    return
                if path == "/api/ack":
                    reviewer = body.get("reviewer")
                    if body.get("confirm") is not True:
                        raise SessionError("confirmation checkbox is required before acknowledging")
                    if not isinstance(reviewer, str):
                        raise SessionError("reviewer name is required")
                    # Ensure latest session state is on disk before binding the ack.
                    from .session import save_session
                    save_session(self.state.session_dir, self.state.session)
                    ack = acknowledge(self.state.session_dir, self.state.session, reviewer)
                    summary = session_summary(self.state.session_dir, self.state.session)
                    self._send_json(200, {"ok": True, "ack": ack, "summary": summary})
                    return
        except SessionError as exc:
            self._error(400, str(exc))
            return

    def _method_not_allowed(self):
        self._drain_body()
        self._error(405, "only GET and POST are supported")

    do_PUT = _method_not_allowed
    do_PATCH = _method_not_allowed
    do_DELETE = _method_not_allowed
    do_HEAD = _method_not_allowed
    do_OPTIONS = _method_not_allowed


def make_workbench_server(
    session_dir: str | Path,
    *,
    host: str = "127.0.0.1",
    port: int = 8788,
    token: str | None = None,
) -> WorkbenchHTTPServer:
    state = WorkbenchState(session_dir, token=token)
    server = WorkbenchHTTPServer((host, port), WorkbenchHandler)
    server.state = state  # type: ignore[attr-defined]
    return server


def workbench_url(server: WorkbenchHTTPServer, host: str) -> str:
    port = server.server_address[1]
    display_host = host
    if host in ("0.0.0.0", "::", ""):
        display_host = "127.0.0.1"
    elif ":" in host and not host.startswith("["):
        display_host = f"[{host}]"
    return f"http://{display_host}:{port}/?token={quote(server.state.token, safe='')}"
