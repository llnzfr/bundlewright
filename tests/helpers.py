"""Shared helpers for bundlewright tests."""

from __future__ import annotations

import json
import shutil
import tempfile
import unittest
import zipfile
from pathlib import Path

from bundlewright.collect import stage_policy
from bundlewright.session import acknowledge, package_session


def base_policy(**overrides) -> dict:
    data = {
        "schema_version": 1,
        "bundle": {"name": "test-bundle", "max_file_bytes": 65536, "max_total_bytes": 262144},
        "files": [{"source": "inputs/app.log", "as": "logs/app.log"}],
        "environment": [],
        "system": False,
        "redaction": {"emails": True, "ip_addresses": False, "custom": [], "allowlist": []},
    }
    for key, value in overrides.items():
        data[key] = value
    return data


def zip_members(path: str | Path) -> dict[str, bytes]:
    with zipfile.ZipFile(path) as zf:
        return {info.filename: zf.read(info) for info in zf.infolist()}


class TempCase(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="bw-test-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)

    def write(self, rel: str, content: str | bytes) -> Path:
        path = self.tmp / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            path.write_bytes(content)
        else:
            path.write_text(content, encoding="utf-8", newline="\n")
        return path

    def write_policy(self, data: dict, name: str = "policy.json") -> Path:
        return self.write(name, json.dumps(data, indent=2) + "\n")

    def write_base_policy(self, name: str = "policy.json", **overrides) -> Path:
        return self.write_policy(base_policy(**overrides), name=name)

    def build_sample(self, *, name: str = "policy.json") -> Path:
        self.write(
            "inputs/app.log",
            "line one ok\n"
            "contact alice@example.com\n"
            "Authorization: Bearer tok_abcdef1234567890\n"
            'password = "app-demo-password"\n'
            "customer CUST-000123\n"
            "home /home/alice/app\n"
            "internal ref PROJECT-FALCON-77\n",
        )
        self.write(
            "inputs/config.json",
            json.dumps({
                "service": "checkout",
                "apiKey": "not-a-known-pattern-key",
                "nested": {"password": "json-demo-password"},
                "contact": "noreply@acme.example",
                "owner": "owner@acme.example",
            }, indent=2) + "\n",
        )
        self.write(
            "inputs/worker.env",
            "APP_MODE=production\n"
            "API_TOKEN=plain-looking-token-value\n"
            "ADMIN_EMAIL=admin@acme.example\n"
            "DB_PASS=env-pass-value\n",
        )
        self.write(
            "inputs/metrics.toml",
            '[auth]\nsecret = "toml-demo-secret"\ncontact = "noreply@acme.example"\n',
        )
        data = {
            "schema_version": 1,
            "bundle": {"name": "acme-support", "max_file_bytes": 65536, "max_total_bytes": 262144},
            "files": [
                {"source": "inputs/app.log", "as": "logs/app.log"},
                {"source": "inputs/config.json", "as": "config/config.json"},
                {"source": "inputs/worker.env", "as": "config/worker.env"},
                {"source": "inputs/metrics.toml", "as": "config/metrics.toml"},
            ],
            "environment": ["APP_MODE", "API_TOKEN", "MISSING_VAR"],
            "system": True,
            "redaction": {
                "emails": True,
                "ip_addresses": False,
                "custom": [{"id": "customer_id", "pattern": "CUST-[0-9]{6}", "class": "customer.id"}],
                "allowlist": ["noreply@acme.example"],
            },
        }
        return self.write_policy(data, name=name)

    def sample_environ(self) -> dict:
        return {"APP_MODE": "production", "API_TOKEN": "plain-looking-token-value"}

    def stage_sample(self, name: str = "session") -> tuple[dict, Path]:
        policy_path = self.build_sample()
        session_dir = self.tmp / name
        session = stage_policy(policy_path, session_dir, environ=self.sample_environ())
        return session, session_dir

    def acknowledge(self, session_dir: Path, session: dict, reviewer: str = "Ada Reviewer") -> dict:
        return acknowledge(session_dir, session, reviewer)

    def package(self, session_dir: Path, name: str = "out.bundle.zip"):
        return package_session(session_dir, self.tmp / name)
