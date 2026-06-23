from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

from lazy_mcp_router.activation import compile_activation
from lazy_mcp_router.backend_compiler import MappingEnvResolver
from lazy_mcp_router.control import ControlPlane, ControlResult
from lazy_mcp_router.l4_doctor import build_l4_doctor_report
from lazy_mcp_router.mcp_capability_catalog_v1 import build_mcp_capability_catalog_v1_report
from lazy_mcp_router.mcp_profile_manager import build_mcp_profile_manager_apply_report
from lazy_mcp_router.router import LazyMcpRouter
from lazy_mcp_router.router_factory import build_router_from_codex

RouterFactory = Callable[..., LazyMcpRouter]
ReportBuilder = Callable[..., dict[str, Any]]


class CliParseError(Exception):
    pass


class SafeArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise CliParseError(message)


def run_cli(
    argv: list[str] | None = None,
    *,
    stdin: str | None = None,
    router_factory: RouterFactory = build_router_from_codex,
    doctor_builder: ReportBuilder = build_l4_doctor_report,
    catalog_builder: ReportBuilder = build_mcp_capability_catalog_v1_report,
    onboard_builder: ReportBuilder = build_mcp_profile_manager_apply_report,
) -> tuple[int, dict[str, Any]]:
    try:
        args = _parser().parse_args(argv)
    except CliParseError:
        return 2, _error("cli", "invalid_cli", "invalid CLI arguments")

    arguments = _call_arguments(args, stdin=stdin)
    if arguments is None:
        return 2, _error("call_tool", "invalid_json", "arguments must be a JSON object")
    if args.subcommand == "activate":
        if not args.dry_run and not args.write_router_config:
            return 2, _error("activate", "invalid_cli", "activate requires --dry-run")
        payload = compile_activation(
            Path(args.manifest) if args.manifest else None,
            write_router_config=args.write_router_config,
            router_config_path=Path(args.config) if args.config else None,
            npx_available=True if args.no_npx_check else None,
        ).to_dict()
        return (0 if payload["ok"] else 1), payload
    if args.subcommand == "doctor":
        report = doctor_builder(
            repo_root=Path(args.repo_root),
            codex_dir=Path(args.codex_dir),
            router_base_url=args.router_url,
            pj_url=args.pj_url,
            output_path=Path(args.output)
            if args.output
            else Path(args.repo_root) / "state" / "l4-doctor.json",
            full=args.full,
            write=args.write,
        )
        return _report_result("doctor", report)
    if args.subcommand == "catalog":
        repo_root = Path(args.repo_root)
        report = catalog_builder(
            repo_root=repo_root,
            router_base_url=args.router_url,
            output_path=(
                Path(args.output)
                if args.output
                else repo_root / "state" / "step10.49-mcp-capability-catalog-v1.json"
            ),
            receipt_path=(
                Path(args.receipt_path)
                if args.receipt_path
                else repo_root / "state" / "receipts" / "router-receipts.jsonl"
            ),
            doctor_path=Path(args.doctor) if args.doctor else None,
            query=args.query,
            backend_id=args.backend_id,
            risk=args.risk,
            state=args.state,
            write=args.write,
        )
        return _report_result("catalog", report)
    if args.subcommand == "onboard":
        report = onboard_builder(
            repo_root=Path(args.repo_root),
            codex_dir=Path(args.codex_dir) if args.codex_dir else None,
            policy_path=Path(args.policy)
            if args.policy
            else Path(args.repo_root) / "profile-manager.policy.toml",
            inventory_path=Path(args.inventory) if args.inventory else None,
            doctor_path=Path(args.doctor) if args.doctor else None,
            catalog_path=Path(args.catalog) if args.catalog else None,
            output_path=(
                Path(args.output)
                if args.output
                else Path(args.repo_root) / "state" / "profile-manager-apply.json"
            ),
            confirm_apply=args.apply,
            write=args.write,
        )
        return _report_result("onboard", report)

    router = router_factory(
        codex_dir=Path(args.codex_dir) if args.codex_dir else None,
        config_path=Path(args.config) if args.config else None,
        env_resolver=MappingEnvResolver(_env_values(args.env)),
        npx_available=True if args.no_npx_check else None,
    )
    try:
        result = ControlPlane(router).execute(*_command(args, arguments)).to_dict()
    finally:
        router.close()
    return (0 if result["ok"] else 1), result


def main(
    argv: list[str] | None = None,
    *,
    router_factory: RouterFactory = build_router_from_codex,
) -> int:
    pretty = "--pretty" in (argv if argv is not None else sys.argv[1:])
    code, payload = run_cli(argv, router_factory=router_factory)
    print(
        json.dumps(
            payload,
            ensure_ascii=False,
            sort_keys=True,
            indent=2 if pretty else None,
            separators=None if pretty else (",", ":"),
        )
    )
    return code


def _parser() -> argparse.ArgumentParser:
    parser = SafeArgumentParser(prog="lazy-mcp-router")
    parser.add_argument("--codex-dir")
    parser.add_argument("--config")
    parser.add_argument("--pretty", action="store_true")
    parser.add_argument("--no-npx-check", action="store_true")
    parser.add_argument("--env", action="append", default=[])
    subcommands = parser.add_subparsers(dest="subcommand", required=True)

    subcommands.add_parser("status")
    subcommands.add_parser("capabilities")
    subcommands.add_parser("backends")

    activate = subcommands.add_parser("activate")
    activate.add_argument("--dry-run", action="store_true")
    activate.add_argument("--manifest")
    activate.add_argument("--write-router-config", action="store_true")
    activate.add_argument("--config")
    activate.add_argument("--pretty", action="store_true")

    doctor = subcommands.add_parser("doctor")
    doctor.add_argument("--repo-root", default=".")
    doctor.add_argument("--codex-dir", default="/home/crazy/.codex")
    doctor.add_argument("--router-url", default="http://127.0.0.1:7791")
    doctor.add_argument("--pj-url", default="http://127.0.0.1:7781/api/codex/mcp-lazy/v2")
    doctor.add_argument("--output")
    doctor.add_argument("--full", action="store_true")
    doctor.add_argument("--write", action="store_true")
    doctor.add_argument("--pretty", action="store_true")

    catalog = subcommands.add_parser("catalog")
    catalog.add_argument("--repo-root", default=".")
    catalog.add_argument("--router-url", default="http://127.0.0.1:7791")
    catalog.add_argument("--receipt-path")
    catalog.add_argument("--doctor")
    catalog.add_argument("--output")
    catalog.add_argument("--query")
    catalog.add_argument("--backend-id")
    catalog.add_argument("--risk")
    catalog.add_argument("--state")
    catalog.add_argument("--write", action="store_true")
    catalog.add_argument("--pretty", action="store_true")

    onboard = subcommands.add_parser("onboard")
    onboard.add_argument("--repo-root", default=".")
    onboard.add_argument("--codex-dir")
    onboard.add_argument("--policy")
    onboard.add_argument("--inventory")
    onboard.add_argument("--doctor")
    onboard.add_argument("--catalog")
    onboard.add_argument("--output")
    onboard.add_argument("--apply", action="store_true")
    onboard.add_argument("--write", action="store_true")
    onboard.add_argument("--pretty", action="store_true")

    search = subcommands.add_parser("search")
    search.add_argument("query")
    search.add_argument("--limit", type=int, default=10)

    describe = subcommands.add_parser("describe")
    describe.add_argument("tool_id")
    describe.add_argument("--no-load", action="store_true")

    load = subcommands.add_parser("load")
    load.add_argument("backend_id")

    call = subcommands.add_parser("call")
    call.add_argument("tool_id")
    args_group = call.add_mutually_exclusive_group()
    args_group.add_argument("--arguments-json")
    args_group.add_argument("--arguments-file")
    args_group.add_argument("--arguments-stdin", action="store_true")
    return parser


def _command(args: argparse.Namespace, arguments: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    if args.subcommand == "status":
        return "status", {}
    if args.subcommand == "capabilities":
        return "capabilities", {}
    if args.subcommand == "backends":
        return "list_backends", {}
    if args.subcommand == "search":
        return "search_tools", {"query": args.query, "limit": args.limit}
    if args.subcommand == "describe":
        return "describe_tool", {"tool_id": args.tool_id, "load_if_missing": not args.no_load}
    if args.subcommand == "load":
        return "load_server", {"backend_id": args.backend_id}
    if args.subcommand == "call":
        return "call_tool", {"tool_id": args.tool_id, "arguments": arguments}
    return "missing_command", {}


def _call_arguments(args: argparse.Namespace, *, stdin: str | None) -> dict[str, Any] | None:
    if getattr(args, "subcommand", None) != "call":
        return {}
    if args.arguments_json:
        return _json_object(args.arguments_json)
    if args.arguments_file:
        try:
            return _json_object(Path(args.arguments_file).read_text(encoding="utf-8"))
        except OSError:
            return None
    if args.arguments_stdin:
        return _json_object(stdin if stdin is not None else sys.stdin.read())
    return {}


def _json_object(value: str) -> dict[str, Any] | None:
    try:
        payload = json.loads(value)
    except json.JSONDecodeError:
        return None
    return payload if isinstance(payload, dict) else None


def _env_values(rows: list[str]) -> dict[str, str]:
    values = {}
    for row in rows:
        key, sep, value = row.partition("=")
        if sep and key:
            values[key] = value
    return values


def _error(command: str, code: str, message: str) -> dict[str, Any]:
    return ControlResult(
        command=command,
        ok=False,
        error={"code": code, "message": message},
    ).to_dict()


def _report_result(command: str, report: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    blocked = report.get("status") == "blocked"
    payload = ControlResult(command=command, ok=not blocked, result=report).to_dict()
    return (1 if blocked else 0), payload


if __name__ == "__main__":
    raise SystemExit(main())
