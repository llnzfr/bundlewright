"""Command-line interface for bundlewright."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import WATERMARK, __version__
from .collect import CollectError, stage_policy
from .policy import PolicyError, load_policy, plan_policy, starter_policy
from .session import (
    ReviewRequired,
    SessionError,
    load_session,
    package_session,
    session_summary,
)
from .verify import VerifyIOError, verify_bundle
from .workbench import make_workbench_server, workbench_url

LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}


class CliError(Exception):
    def __init__(self, message: str, code: int = 2):
        super().__init__(message)
        self.code = code


def _print_json(payload) -> None:
    print(json.dumps(payload, ensure_ascii=False, indent=2))


def _cmd_init(args) -> int:
    out = Path(args.out)
    if out.exists():
        raise CliError(f"refusing to overwrite existing file: {out}")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(starter_policy(), indent=2) + "\n", encoding="utf-8")
    print(f"Wrote starter policy: {out}")
    print("Next: add allowlisted 'files' and environment names, then run:")
    print(f"  bundlewright plan {out}")
    return 0


def _cmd_plan(args) -> int:
    plan = plan_policy(args.policy)
    if args.json:
        _print_json(plan)
    else:
        print(f"Policy: {plan['policy_name']}  ({plan['policy_dir']})")
        print(f"Limits: {plan['limits']['max_file_bytes']} bytes/file, {plan['limits']['max_total_bytes']} bytes total")
        print("Files (metadata only; contents were not read):")
        if not plan["files"]:
            print("  (none)")
        for item in plan["files"]:
            size = "-" if item["size"] is None else str(item["size"])
            print(f"  [{item['status']:>18}] {item['source']} -> {item['archive_path']}  size={size}")
        if plan["environment"]:
            print("Environment (selected names only):")
            for item in plan["environment"]:
                flags = []
                if not item["present"]:
                    flags.append("unset")
                if item["will_redact"]:
                    flags.append("value will be redacted")
                print(f"  {item['name']}: {', '.join(flags) or 'plain value'}")
        if plan["system"]:
            print("System metadata: minimal runtime info (no hostname or username)")
        for warning in plan["warnings"]:
            print(f"WARNING {warning['code']}: {warning['message']}")
        for error in plan["errors"]:
            print(f"ERROR {error['code']}: {error.get('source') or error['message']}")
        print(f"Ready files: {plan['counts']['ready']}/{plan['counts']['files']}  warnings={plan['counts']['warnings']}  errors={plan['counts']['errors']}")
        print("Plan: OK" if plan["ok"] else "Plan: BLOCKED")
    return 0 if plan["ok"] else 1


def _print_stage_human(summary: dict, session_dir: str) -> None:
    counts = summary["counts"]
    print(f"Staged bundle '{summary['bundle']['name']}' in {session_dir}")
    print(f"Files: {counts['files_total']}  redactions recorded: {counts['redactions']}")
    for name, count in counts["by_class"].items():
        print(f"  {name}: {count}")
    if summary["overrides"]["keep"] or summary["overrides"]["redact_terms"]:
        print("Literal overrides are active.")
    print(f"Session fingerprint: {summary['fingerprint']}")
    print("The original snapshots and placeholder salt stay in the local session and NEVER enter the bundle.")
    print("Next steps:")
    print(f"  bundlewright serve {session_dir}")
    print("  (acknowledge the reviewed files in the local workbench)")
    print(f"  bundlewright package {session_dir} --out support.bundle.zip")


def _cmd_stage(args) -> int:
    session = stage_policy(args.policy, args.session)
    summary = session_summary(args.session, session)
    if args.json:
        _print_json(summary)
    else:
        _print_stage_human(summary, args.session)
    return 0


def _cmd_serve(args) -> int:
    server = make_workbench_server(args.session, host=args.host, port=args.port)
    try:
        url = workbench_url(server, args.host)
        print(f"bundlewright review workbench: {url}")
        if args.host not in LOOPBACK_HOSTS:
            print("WARNING: non-loopback host selected; original snapshots are exposed to the network.", file=sys.stderr)
        print("Press Ctrl+C to stop. Keep this URL private while the server runs.")
        sys.stdout.flush()
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print("\nWorkbench stopped.")
    finally:
        server.server_close()
    return 0


def _cmd_status(args) -> int:
    session = load_session(args.session)
    summary = session_summary(args.session, session)
    if args.json:
        _print_json(summary)
        return 0
    print(f"Bundle: {summary['bundle']['name']}")
    print(f"Session: {summary['session_dir']}")
    print(f"Fingerprint: {summary['fingerprint']}")
    print(f"Review: {'ACKNOWLEDGED' if summary['reviewed'] else 'LOCKED'}")
    if summary["reviewed"]:
        print(f"  reviewer: {summary['ack']['reviewer']} at {summary['ack']['acknowledged_at']}")
    else:
        print(f"  reason: {summary['ack_error']}")
    counts = summary["counts"]
    print(f"Files: {counts['files_included']} included, {counts['files_excluded']} excluded, {counts['files_total']} total")
    print(f"Redactions: {counts['redactions']}")
    for item in summary["files"]:
        print(f"  [{item['decision']:>7}] {item['path']}  findings={item['findings_count']}  bytes={item['redacted_size']}")
    if summary["overrides"]["keep"]:
        print(f"Keep literals: {', '.join(summary['overrides']['keep'])}")
    if summary["overrides"]["redact_terms"]:
        print(f"Redact literals: {', '.join(summary['overrides']['redact_terms'])}")
    print(f"Next: {summary['next_step']}")
    return 0


def _cmd_package(args) -> int:
    result = package_session(args.session, args.out)
    if args.json:
        _print_json(result)
    else:
        print(f"Packaged bundle: {result['bundle']}")
        print(f"SHA-256: {result['sha256']}  ({result['size']} bytes)")
        print(f"Sidecar: {result['sidecar']}")
        print(f"Files included: {result['files']}  excluded: {len(result['excluded'])}  redactions: {result['redactions']}")
        print(f"Reviewer: {result['reviewer']}  acknowledged: {result['acknowledged_at']}")
        print("Verify before sending:")
        print(f"  bundlewright verify {result['bundle']} --checksum {result['sidecar']}")
    return 0


def _cmd_verify(args) -> int:
    report = verify_bundle(args.bundle, checksum_path=args.checksum)
    if args.json:
        _print_json(report)
    else:
        print(f"Bundle: {report['bundle']}")
        print(f"SHA-256: {report['sha256']}  ({report['size']} bytes)")
        print(f"Sender digest: {report['sender_digest']['status']}")
        print("Checks:")
        for name, status in report["checks"].items():
            print(f"  {name:>18}: {status}")
        if report["summary"]:
            s = report["summary"]
            print(f"Summary: bundle={s.get('bundle_name')} reviewer={s.get('reviewer')} acknowledged={s.get('acknowledged_at')} files={s.get('files')} redactions={s.get('redactions')}")
        if report["violations"]:
            print(f"Violations ({len(report['violations'])}):")
            for v in report["violations"]:
                member = f" [{v['member']}]" if v.get("member") else ""
                detail = f": {v['detail']}" if v.get("detail") else ""
                print(f"  - {v['code']}{member}{detail}")
        print("VERIFIED" if report["ok"] else "VERIFICATION FAILED")
    return 0 if report["ok"] else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="bundlewright",
        description="Local-first support-bundle redaction workbench: allowlist, review, manifest hashes, offline verify.",
    )
    parser.add_argument("--version", action="version", version=f"bundlewright {__version__} ({WATERMARK})")
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="write a starter JSON policy")
    p_init.add_argument("--out", default="policy.json", help="output policy path (default: policy.json)")
    p_init.set_defaults(func=_cmd_init)

    p_plan = sub.add_parser("plan", help="metadata-only plan; never reads selected file contents")
    p_plan.add_argument("policy")
    p_plan.add_argument("--json", action="store_true")
    p_plan.set_defaults(func=_cmd_plan)

    p_stage = sub.add_parser("stage", help="collect allowed files, redact them and create a local review session")
    p_stage.add_argument("policy")
    p_stage.add_argument("--session", required=True, help="new local review-session directory")
    p_stage.add_argument("--json", action="store_true")
    p_stage.set_defaults(func=_cmd_stage)

    p_serve = sub.add_parser("serve", help="serve the token-protected review workbench on localhost")
    p_serve.add_argument("session")
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=8788)
    p_serve.set_defaults(func=_cmd_serve)

    p_status = sub.add_parser("status", help="show session decisions, overrides and acknowledgement status")
    p_status.add_argument("session")
    p_status.add_argument("--json", action="store_true")
    p_status.set_defaults(func=_cmd_status)

    p_package = sub.add_parser("package", help="export the bundle zip (requires a current reviewer acknowledgement)")
    p_package.add_argument("session")
    p_package.add_argument("--out", required=True)
    p_package.add_argument("--json", action="store_true")
    p_package.set_defaults(func=_cmd_package)

    p_verify = sub.add_parser("verify", help="verify a bundle offline without extracting it")
    p_verify.add_argument("bundle")
    p_verify.add_argument("--checksum", help="optional sidecar SHA-256 file")
    p_verify.add_argument("--json", action="store_true")
    p_verify.set_defaults(func=_cmd_verify)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except PolicyError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    except CollectError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        for problem in exc.problems:
            source = problem.get("source") or ""
            print(f"  - {problem['code']}: {source} {problem.get('message', '')}".rstrip(), file=sys.stderr)
        return 1
    except ReviewRequired as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    except SessionError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    except VerifyIOError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    except CliError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return exc.code
    except OSError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
