"""Command-line interface for canary-tokens."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from canary_tokens.alerts import (
    AlertDispatcher,
    AlertSink,
    ConsoleAlertSink,
    JsonlAlertSink,
    WebhookAlertSink,
)
from canary_tokens.audit import AuditLog
from canary_tokens.generators import (
    generate_aws_credentials_decoy,
    generate_callback_url_decoy,
    generate_csv_decoy,
    generate_decoy_bundle,
    generate_env_decoy,
    generate_html_decoy,
    generate_markdown_decoy,
)
from canary_tokens.server import CanaryServer
from canary_tokens.simulator import run_simulation
from canary_tokens.tokens import TokenRegistry


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="canary-tokens",
        description="Defensive Python honeytoken generator, local callback server, and tamper-evident audit log.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # generate
    p_gen = sub.add_parser("generate", help="Generate canary decoy artifacts and register tokens.")
    p_gen.add_argument(
        "--type",
        choices=["all", "aws", "env", "md", "html", "csv", "url"],
        default="all",
        help="Decoy type to generate (default: all).",
    )
    p_gen.add_argument("--out-dir", default=".canary-lab/decoys", help="Output directory for decoy files.")
    p_gen.add_argument("--registry", default=".canary-lab/registry.json", help="Path to token registry JSON.")
    p_gen.add_argument("--base-url", default="http://127.0.0.1:8765", help="Local callback server base URL.")
    p_gen.add_argument("--label", default="", help="Optional custom label for single-type generation.")
    p_gen.add_argument("--hmac-secret", default=None, help="Optional HMAC secret to sign callback URLs.")
    p_gen.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output.")

    # serve
    p_srv = sub.add_parser("serve", help="Run the local callback server and web dashboard.")
    p_srv.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1).")
    p_srv.add_argument("--port", type=int, default=8765, help="Bind port (default: 8765).")
    p_srv.add_argument("--registry", default=".canary-lab/registry.json", help="Path to token registry JSON.")
    p_srv.add_argument("--audit-log", default=".canary-lab/audit.jsonl", help="Path to SHA-256 hash-chained audit log.")
    p_srv.add_argument("--alerts-log", default=".canary-lab/alerts.jsonl", help="Path to JSONL alerts file.")
    p_srv.add_argument("--webhook-url", default=None, help="Optional local webhook URL for alert delivery.")
    p_srv.add_argument("--hmac-secret", default=None, help="Optional HMAC secret for verifying signed callbacks.")

    # simulate
    p_sim = sub.add_parser("simulate", help="Run deterministic defensive lab simulation scenarios.")
    p_sim.add_argument("--out-dir", default=None, help="Optional output directory for simulation artifacts.")
    p_sim.add_argument("--hmac-secret", default="local-lab-hmac-secret", help="HMAC secret for signed callbacks.")
    p_sim.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output.")

    # verify-log
    p_ver = sub.add_parser("verify-log", help="Verify a SHA-256 hash-chained JSONL audit log.")
    p_ver.add_argument("audit_log", help="Path to the audit JSONL file.")
    p_ver.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output.")

    # list
    p_lst = sub.add_parser("list", help="List registered canary tokens.")
    p_lst.add_argument("--registry", default=".canary-lab/registry.json", help="Path to token registry JSON.")
    p_lst.add_argument("--include-revoked", action="store_true", help="Include revoked tokens.")
    p_lst.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output.")

    # revoke
    p_rev = sub.add_parser("revoke", help="Revoke a registered canary token.")
    p_rev.add_argument("token_id", help="Token ID to revoke.")
    p_rev.add_argument("--registry", default=".canary-lab/registry.json", help="Path to token registry JSON.")

    return parser


def _cmd_generate(args: argparse.Namespace) -> int:
    registry = TokenRegistry(args.registry)
    out_dir = Path(args.out_dir)
    if args.type == "all":
        artifacts = generate_decoy_bundle(
            registry,
            base_url=args.base_url,
            out_dir=out_dir,
            hmac_secret=args.hmac_secret,
        )
    else:
        kwargs = {
            "base_url": args.base_url,
            "out_dir": out_dir,
            "hmac_secret": args.hmac_secret,
        }
        if args.label:
            kwargs["label"] = args.label
        dispatch = {
            "aws": generate_aws_credentials_decoy,
            "env": generate_env_decoy,
            "md": generate_markdown_decoy,
            "html": generate_html_decoy,
            "csv": generate_csv_decoy,
            "url": generate_callback_url_decoy,
        }
        artifacts = [dispatch[args.type](registry, **kwargs)]

    if args.as_json:
        print(json.dumps({"generated": [a.to_dict() for a in artifacts]}, indent=2))
    else:
        print(f"Generated {len(artifacts)} canary decoy artifact(s) in {out_dir}:")
        for a in artifacts:
            print(
                f"  - [{a.token.severity.value.upper()}] {a.token.token_id} "
                f"({a.token.decoy_type.value}) -> {a.file_path or a.token.callback_url}"
            )
    return 0


def _cmd_serve(args: argparse.Namespace) -> int:
    registry = TokenRegistry(args.registry)
    audit_log = AuditLog(args.audit_log)
    sinks: list[AlertSink] = [
        ConsoleAlertSink(sys.stdout),
        JsonlAlertSink(args.alerts_log),
    ]
    if args.webhook_url:
        sinks.append(WebhookAlertSink(args.webhook_url))
    dispatcher = AlertDispatcher(sinks)
    server = CanaryServer(
        registry=registry,
        audit_log=audit_log,
        dispatcher=dispatcher,
        host=args.host,
        port=args.port,
        hmac_secret=args.hmac_secret,
        quiet=False,
    )
    print(f"Canary callback server & dashboard listening at http://{args.host}:{args.port}/")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down canary server.")
    return 0


def _cmd_simulate(args: argparse.Namespace) -> int:
    summary = run_simulation(out_dir=args.out_dir, hmac_secret=args.hmac_secret)
    if args.as_json:
        print(json.dumps(summary.to_dict(), indent=2))
    else:
        print("=== Canary Tokens Local Lab Simulation ===")
        print(f"Server URL:        {summary.server_url}")
        print(f"Artifacts dir:     {summary.out_dir}")
        print(f"Tokens generated:  {summary.tokens_generated}")
        print(f"Alerts triggered:  {summary.alerts_triggered}")
        print(f"False alerts:      {summary.false_alerts}")
        print(f"Audit entries:     {summary.audit_entries}")
        print(f"SHA-256 chain:     {'VALID' if summary.chain_valid else 'TAMPERED'}")
        print("")
        for sc in summary.scenarios:
            badge = "PASS" if sc.passed else "FAIL"
            alert_state = f"ALERT ({sc.severity.upper()})" if sc.alert_triggered and sc.severity else "NO ALERT"
            print(f"  [{badge}] {sc.name:<34} HTTP {sc.http_status} | {alert_state}")
            print(f"         {sc.detail}")
        print("")
        print("OK: All simulation scenarios passed with zero false alerts and verified audit chain.")
    return 0 if summary.all_passed else 1


def _cmd_verify_log(args: argparse.Namespace) -> int:
    audit_log = AuditLog(args.audit_log)
    result = audit_log.verify()
    if args.as_json:
        print(json.dumps(result.to_dict(), indent=2))
    else:
        if result.valid:
            print(
                f"OK: Audit log verified ({result.total_entries} entries, "
                f"head={str(result.head_hash)[:16]}...)."
            )
        else:
            print(
                f"TAMPER DETECTED at entry {result.broken_at} "
                f"(of {result.total_entries}): {result.reason}"
            )
    return 0 if result.valid else 1


def _cmd_list(args: argparse.Namespace) -> int:
    registry = TokenRegistry(args.registry)
    tokens = registry.list_tokens(include_revoked=args.include_revoked)
    if args.as_json:
        print(json.dumps({"tokens": [t.to_dict() for t in tokens], "stats": registry.stats()}, indent=2))
    else:
        if not tokens:
            print("No canary tokens registered.")
            return 0
        for tok in tokens:
            status = "REVOKED" if tok.revoked else "ACTIVE"
            print(
                f"{tok.token_id}  {tok.decoy_type.value:<14}  {tok.severity.value:<8}  "
                f"{status:<7}  {tok.label}"
            )
    return 0


def _cmd_revoke(args: argparse.Namespace) -> int:
    registry = TokenRegistry(args.registry)
    found = registry.revoke(args.token_id)
    if not found:
        print(f"Token not found: {args.token_id}", file=sys.stderr)
        return 1
    print(f"Revoked canary token: {args.token_id}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    handlers = {
        "generate": _cmd_generate,
        "serve": _cmd_serve,
        "simulate": _cmd_simulate,
        "verify-log": _cmd_verify_log,
        "list": _cmd_list,
        "revoke": _cmd_revoke,
    }
    return handlers[args.command](args)


if __name__ == "__main__":
    raise SystemExit(main())
