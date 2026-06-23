from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import time
import tomllib
from collections import Counter
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from lazy_mcp_router.codex_config import CodexScanResult, DiscoveredBackend, scan_codex_configs
from lazy_mcp_router.mcp_capability_catalog_v1 import MCP_CAPABILITY_CATALOG_V1_SCHEMA_VERSION
from lazy_mcp_router.mcp_change_doctor import MCP_CHANGE_DOCTOR_SCHEMA_VERSION, _exception_summary
from lazy_mcp_router.mcp_onboarding_wizard import SECRET_FRAGMENTS
from lazy_mcp_router.runtime_freeze_gate import DEFAULT_REPO_ROOT

MCP_PROFILE_INVENTORY_SCHEMA_VERSION = "step10.51.mcp_profile_inventory_graph.v1"
MCP_PROFILE_MANAGER_SCHEMA_VERSION = "step10.52.mcp_profile_manager_dry_run.v1"
MCP_PROFILE_MANAGER_APPLY_SCHEMA_VERSION = "lazy_mcp_router.profile_manager_apply.v1"
MCP_BROWSER_PROFILE_POST_APPLY_SCHEMA_VERSION = "step10.52C.browser_profile_post_apply_smoke.v1"
MCP_PROFILE_POLICY_SCHEMA_VERSION = "lazy_mcp_router_profile_manager_policy.v1"

DEFAULT_INVENTORY_OUTPUT_PATH = (
    DEFAULT_REPO_ROOT / "state" / "step10.51-mcp-profile-inventory-graph.json"
)
DEFAULT_MANAGER_OUTPUT_PATH = (
    DEFAULT_REPO_ROOT / "state" / "step10.52-mcp-profile-manager-dry-run.json"
)
DEFAULT_APPLY_OUTPUT_PATH = DEFAULT_REPO_ROOT / "state" / "profile-manager-apply.json"
DEFAULT_BROWSER_POST_APPLY_OUTPUT_PATH = (
    DEFAULT_REPO_ROOT / "state" / "step10.52C-browser-profile-post-apply-smoke.json"
)
DEFAULT_POLICY_PATH = DEFAULT_REPO_ROOT / "profile-manager.policy.toml"
DEFAULT_DOCTOR_PATH = DEFAULT_REPO_ROOT / "state" / "step10.36-mcp-change-doctor.json"
DEFAULT_CATALOG_PATH = DEFAULT_REPO_ROOT / "state" / "step10.49-mcp-capability-catalog-v1.json"
OBSERVED_ONLY_MODES = {"observed_only"}
MANAGED_MODES = {"managed"}


def build_mcp_profile_inventory_graph_report(
    *,
    codex_dir: Path | None = None,
    output_path: Path = DEFAULT_INVENTORY_OUTPUT_PATH,
    write: bool = True,
    now: float | None = None,
) -> dict[str, Any]:
    clock = time.time() if now is None else now
    root = codex_dir or (Path.home() / ".codex")
    try:
        scan = scan_codex_configs(root)
        profiles, flattened = _profiles_from_scan(scan, root)
        files = _profile_files(root)
        checks = {
            "codex_dir_readable": root.exists() and root.is_dir(),
            "profile_files_readable": all(_path_readable(path) for _, path in files),
            "artifact_secret_clean": True,
        }
        warnings = _inventory_warnings(scan, profiles, files)
        status = "warn" if warnings else "verified"
    except Exception as exc:  # pragma: no cover - defensive
        scan = CodexScanResult(backends=[], diagnostics=[], auto_rules=[])
        profiles = []
        flattened = []
        files = []
        checks = {
            "codex_dir_readable": root.exists() and root.is_dir(),
            "profile_files_readable": False,
            "artifact_secret_clean": True,
        }
        warnings = [_exception_summary(exc)]
        status = "blocked"
    failed_checks = [name for name, ok in checks.items() if ok is not True]
    if failed_checks:
        status = "blocked"
    server_index = _server_index(flattened)
    enabled_profiles = [row for row in profiles if row["enabled_server_count"] > 0]
    report = {
        "schema_version": MCP_PROFILE_INVENTORY_SCHEMA_VERSION,
        "step": "10.51",
        "status": status,
        "generated_at": _iso_utc(clock),
        "ts": clock,
        "mode": "read_only_profile_inventory_graph",
        "codex_dir": str(root),
        "output_path": str(output_path),
        "checks": checks,
        "failed_checks": failed_checks,
        "warnings": warnings,
        "summary": {
            "profile_count": len(profiles),
            "enabled_profile_count": len(enabled_profiles),
            "server_count": len(server_index),
            "enabled_server_instance_count": sum(row["enabled"] for row in flattened),
            "default_enabled_count": _profile_enabled_count(profiles, "default"),
            "default_servers": _profile_enabled_servers(profiles, "default"),
            "profile_modes": {},
            "diagnostic_count": len(scan.diagnostics),
        },
        "profiles": profiles,
        "servers": [server_index[name] for name in sorted(server_index)],
        "server_index": server_index,
        "auto_rules": list(scan.auto_rules),
        "diagnostics": [_safe_diagnostic(row) for row in scan.diagnostics],
        "rollback_sources": _rollback_sources(files),
        "artifact_secret_clean": True,
    }
    report["artifact_secret_clean"] = _artifact_secret_clean(report)
    if not report["artifact_secret_clean"]:
        report["checks"]["artifact_secret_clean"] = False
        report["failed_checks"].append("artifact_secret_clean")
        report["status"] = "blocked"
    if write:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(
            json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
    return report


def build_mcp_profile_manager_apply_report(
    *,
    repo_root: Path = DEFAULT_REPO_ROOT,
    codex_dir: Path | None = None,
    policy_path: Path = DEFAULT_POLICY_PATH,
    inventory_path: Path | None = None,
    doctor_path: Path | None = None,
    catalog_path: Path | None = None,
    output_path: Path = DEFAULT_APPLY_OUTPUT_PATH,
    confirm_apply: bool = False,
    write: bool = False,
    now: float | None = None,
) -> dict[str, Any]:
    clock = time.time() if now is None else now
    root = codex_dir or (Path.home() / ".codex")
    dry_run = build_mcp_profile_manager_dry_run_report(
        repo_root=repo_root,
        codex_dir=root,
        policy_path=policy_path,
        inventory_path=inventory_path,
        doctor_path=doctor_path,
        catalog_path=catalog_path,
        output_path=DEFAULT_MANAGER_OUTPUT_PATH,
        write=False,
        now=clock,
    )
    ready = [row for row in dry_run.get("profiles", []) if row.get("ready_to_apply") is True]
    applied_profiles: list[str] = []
    backups: list[dict[str, str]] = []
    apply_errors: list[dict[str, str]] = []
    if confirm_apply and dry_run.get("failed_checks") == []:
        server_configs = _mcp_server_config_index(root)
        for row in ready:
            result = _apply_profile_row(root, row, server_configs, clock)
            if result["ok"]:
                applied_profiles.append(str(row.get("profile")))
                backups.append(
                    {
                        "profile": str(row.get("profile")),
                        "source_path": result["source_path"],
                        "backup_path": result["backup_path"],
                    }
                )
            else:
                apply_errors.append(
                    {
                        "profile": str(row.get("profile")),
                        "reason": result["reason"],
                    }
                )
    postflight = build_mcp_profile_manager_dry_run_report(
        repo_root=repo_root,
        codex_dir=root,
        policy_path=policy_path,
        doctor_path=doctor_path,
        catalog_path=catalog_path,
        output_path=DEFAULT_MANAGER_OUTPUT_PATH,
        write=False,
        now=clock,
    )
    failed_checks = _apply_failed_checks(dry_run, apply_errors, confirm_apply)
    status = _apply_status(confirm_apply, failed_checks, postflight)
    report = {
        "schema_version": MCP_PROFILE_MANAGER_APPLY_SCHEMA_VERSION,
        "status": status,
        "generated_at": _iso_utc(clock),
        "ts": clock,
        "mode": "apply" if confirm_apply else "dry_run_only",
        "codex_dir": str(root),
        "policy_path": str(policy_path),
        "output_path": str(output_path),
        "confirm_apply": confirm_apply,
        "dry_run": {
            "status": dry_run.get("status"),
            "failed_checks": dry_run.get("failed_checks") or [],
            "summary": dry_run.get("summary") or {},
        },
        "postflight": {
            "status": postflight.get("status"),
            "failed_checks": postflight.get("failed_checks") or [],
            "summary": postflight.get("summary") or {},
        },
        "profiles": dry_run.get("profiles") or [],
        "ready_profiles": [str(row.get("profile")) for row in ready],
        "applied_profiles": applied_profiles,
        "backups": backups,
        "apply_errors": apply_errors,
        "failed_checks": failed_checks,
        "rollback_note": _apply_rollback_note(backups, confirm_apply),
        "artifact_secret_clean": True,
    }
    report["artifact_secret_clean"] = _artifact_secret_clean(report)
    if not report["artifact_secret_clean"]:
        report["status"] = "blocked"
        report["failed_checks"].append("artifact_secret_clean")
    if write:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(
            json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
    return report


def build_mcp_profile_manager_dry_run_report(
    *,
    repo_root: Path = DEFAULT_REPO_ROOT,
    codex_dir: Path | None = None,
    policy_path: Path = DEFAULT_POLICY_PATH,
    inventory_path: Path | None = None,
    doctor_path: Path | None = None,
    catalog_path: Path | None = None,
    output_path: Path = DEFAULT_MANAGER_OUTPUT_PATH,
    write: bool = True,
    now: float | None = None,
) -> dict[str, Any]:
    clock = time.time() if now is None else now
    root = codex_dir or (Path.home() / ".codex")
    inventory = _load_or_build_inventory(root, inventory_path, clock)
    policy = _load_policy(policy_path)
    doctor = _load_doctor(doctor_path or repo_root / "state" / DEFAULT_DOCTOR_PATH.name)
    catalog = _load_catalog(catalog_path or repo_root / "state" / DEFAULT_CATALOG_PATH.name)
    checks = {
        "inventory_readable": inventory["readable"],
        "inventory_schema": inventory["schema_ok"],
        "inventory_not_blocked": inventory["status"] != "blocked",
        "policy_readable": policy["readable"],
        "policy_schema": policy["schema_ok"],
        "doctor_readable": doctor["readable"],
        "doctor_schema": doctor["schema_ok"],
        "doctor_has_no_failed_checks": doctor["failed_checks"] == [],
        "catalog_readable": catalog["readable"],
        "catalog_schema": catalog["schema_ok"],
        "catalog_not_blocked": catalog["status"] != "blocked",
        "artifact_secret_clean": True,
    }
    failed_checks = [name for name, ok in checks.items() if ok is not True]
    profiles = (
        _profile_plan_rows(inventory["profiles"], policy["profiles"])
        if not failed_checks
        else _blocked_profile_rows(inventory["profiles"], policy["profiles"])
    )
    warnings = _manager_warnings(inventory, policy, doctor, catalog, profiles)
    status = "blocked" if failed_checks else "warn" if warnings else "verified"
    summary = _manager_summary(profiles, inventory)
    report = {
        "schema_version": MCP_PROFILE_MANAGER_SCHEMA_VERSION,
        "step": "10.52",
        "status": status,
        "generated_at": _iso_utc(clock),
        "ts": clock,
        "mode": "dry_run_only",
        "codex_dir": str(root),
        "policy_path": str(policy_path),
        "inventory_path": inventory.get("artifact_path"),
        "output_path": str(output_path),
        "checks": checks,
        "failed_checks": failed_checks,
        "warnings": warnings,
        "summary": summary,
        "doctor": {
            "status": doctor["status"],
            "failed_checks": doctor["failed_checks"],
            "warning_count": len(doctor["warnings"]),
        },
        "catalog": {
            "status": catalog["status"],
            "failed_checks": catalog["failed_checks"],
            "tool_count": catalog["tool_count"],
            "backend_count": catalog["backend_count"],
        },
        "policy": {
            "schema_version": policy.get("schema_version"),
            "profile_count": len(policy["profiles"]),
            "managed_profiles": sorted(
                name for name, row in policy["profiles"].items() if row["mode"] == "managed"
            ),
            "observed_only_profiles": sorted(
                name for name, row in policy["profiles"].items() if row["mode"] == "observed_only"
            ),
        },
        "profiles": profiles,
        "would_add": _profile_action_index(profiles, "would_add"),
        "would_remove": _profile_action_index(profiles, "would_remove"),
        "would_keep": _profile_action_index(profiles, "would_keep"),
        "would_not_touch": _profile_action_index(profiles, "would_not_touch"),
        "rollback_sources": inventory.get("rollback_sources", []),
        "next_recommendation": _next_recommendation(profiles, failed_checks),
        "rollback_note": "Dry-run only. No ~/.codex config was modified.",
        "artifact_secret_clean": True,
    }
    report["artifact_secret_clean"] = _artifact_secret_clean(report)
    if not report["artifact_secret_clean"]:
        report["checks"]["artifact_secret_clean"] = False
        report["failed_checks"].append("artifact_secret_clean")
        report["status"] = "blocked"
    if write:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(
            json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
    return report


def build_browser_profile_post_apply_smoke_report(
    *,
    repo_root: Path = DEFAULT_REPO_ROOT,
    codex_dir: Path | None = None,
    policy_path: Path = DEFAULT_POLICY_PATH,
    inventory_path: Path | None = None,
    manager_path: Path | None = None,
    output_path: Path = DEFAULT_BROWSER_POST_APPLY_OUTPUT_PATH,
    write: bool = True,
    run_codex_cli: bool = False,
    codex_cli_result: dict[str, Any] | None = None,
    now: float | None = None,
) -> dict[str, Any]:
    clock = time.time() if now is None else now
    root = codex_dir or (Path.home() / ".codex")
    inventory_output = inventory_path or repo_root / "state" / DEFAULT_INVENTORY_OUTPUT_PATH.name
    manager_output = manager_path or repo_root / "state" / DEFAULT_MANAGER_OUTPUT_PATH.name
    policy = policy_path if policy_path.is_absolute() else repo_root / policy_path
    inventory = build_mcp_profile_inventory_graph_report(
        codex_dir=root,
        output_path=inventory_output,
        write=True,
        now=clock,
    )
    manager = build_mcp_profile_manager_dry_run_report(
        repo_root=repo_root,
        codex_dir=root,
        policy_path=policy,
        inventory_path=inventory_output,
        output_path=manager_output,
        write=True,
        now=clock,
    )
    browser = _profile_by_name(manager.get("profiles"), "browser")
    default_servers = _safe_string_list(
        (inventory.get("summary") or {}).get("default_servers")
        if isinstance(inventory.get("summary"), dict)
        else []
    )
    browser_servers = _safe_string_list(browser.get("current_servers")) if browser else []
    expected_browser_servers = ["chrome-devtools", "lazy-mcp-router", "playwright"]
    expected_default_servers = ["lazy-mcp-router"]
    cli = (
        codex_cli_result
        if codex_cli_result is not None
        else _codex_profile_mcp_list("browser")
        if run_codex_cli
        else _codex_cli_skipped()
    )
    safe_cli = _safe_codex_cli_result(cli, expected_browser_servers)
    checks = {
        "inventory_failed_checks_empty": inventory.get("failed_checks") == [],
        "manager_failed_checks_empty": manager.get("failed_checks") == [],
        "drift_count_zero": (manager.get("summary") or {}).get("drift_count") == 0,
        "ready_action_count_zero": (manager.get("summary") or {}).get("ready_action_count") == 0,
        "browser_server_set": browser_servers == expected_browser_servers,
        "default_surface_unchanged": default_servers == expected_default_servers,
        "artifact_secret_clean": True,
    }
    warnings = _post_apply_warnings(manager, safe_cli, expected_browser_servers)
    failed_checks = [name for name, ok in checks.items() if ok is not True]
    status = "blocked" if failed_checks else "warn" if warnings else "verified"
    report = {
        "schema_version": MCP_BROWSER_PROFILE_POST_APPLY_SCHEMA_VERSION,
        "step": "10.52C",
        "status": status,
        "generated_at": _iso_utc(clock),
        "ts": clock,
        "mode": "browser_profile_post_apply_smoke",
        "codex_dir": str(root),
        "output_path": str(output_path),
        "inventory_path": str(inventory_output),
        "manager_path": str(manager_output),
        "checks": checks,
        "failed_checks": failed_checks,
        "warnings": warnings,
        "browser_servers": browser_servers,
        "expected_browser_servers": expected_browser_servers,
        "default_servers": default_servers,
        "expected_default_servers": expected_default_servers,
        "profile_manager_summary": manager.get("summary") or {},
        "codex_cli": safe_cli,
        "rollback_note": (
            "Restore /home/crazy/.codex/browser.config.toml from the Step 10.52B backup "
            "if browser profile cutover must be reverted."
        ),
        "artifact_secret_clean": True,
    }
    report["artifact_secret_clean"] = _artifact_secret_clean(report)
    if not report["artifact_secret_clean"]:
        report["checks"]["artifact_secret_clean"] = False
        report["failed_checks"].append("artifact_secret_clean")
        report["status"] = "blocked"
    if write:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(
            json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
    return report


def main_inventory(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="step10_51_mcp_profile_inventory_graph")
    parser.add_argument("--codex-dir")
    parser.add_argument("--output")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--pretty", action="store_true")
    args = parser.parse_args(argv)
    output_path = Path(args.output) if args.output else DEFAULT_INVENTORY_OUTPUT_PATH
    try:
        report = build_mcp_profile_inventory_graph_report(
            codex_dir=Path(args.codex_dir) if args.codex_dir else None,
            output_path=output_path,
            write=not args.dry_run,
        )
    except Exception as exc:
        print(json.dumps({"status": "error", "error": _exception_summary(exc)}, sort_keys=True))
        return 2
    _print_report(report, pretty=args.pretty)
    return 1 if report["status"] == "blocked" else 0


def main_manager(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="step10_52_mcp_profile_manager_dry_run")
    parser.add_argument("--repo-root", default=str(DEFAULT_REPO_ROOT))
    parser.add_argument("--codex-dir")
    parser.add_argument("--policy")
    parser.add_argument("--inventory")
    parser.add_argument("--doctor")
    parser.add_argument("--catalog")
    parser.add_argument("--output")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--pretty", action="store_true")
    args = parser.parse_args(argv)
    repo_root = Path(args.repo_root)
    output_path = (
        Path(args.output) if args.output else repo_root / "state" / DEFAULT_MANAGER_OUTPUT_PATH.name
    )
    policy_path = Path(args.policy) if args.policy else repo_root / DEFAULT_POLICY_PATH.name
    try:
        report = build_mcp_profile_manager_dry_run_report(
            repo_root=repo_root,
            codex_dir=Path(args.codex_dir) if args.codex_dir else None,
            policy_path=policy_path,
            inventory_path=Path(args.inventory) if args.inventory else None,
            doctor_path=Path(args.doctor) if args.doctor else None,
            catalog_path=Path(args.catalog) if args.catalog else None,
            output_path=output_path,
            write=not args.dry_run,
        )
    except Exception as exc:
        print(json.dumps({"status": "error", "error": _exception_summary(exc)}, sort_keys=True))
        return 2
    _print_report(report, pretty=args.pretty)
    return 1 if report["status"] == "blocked" else 0


def main_browser_post_apply(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="step10_52C_browser_profile_post_apply_smoke")
    parser.add_argument("--repo-root", default=str(DEFAULT_REPO_ROOT))
    parser.add_argument("--codex-dir")
    parser.add_argument("--policy")
    parser.add_argument("--inventory")
    parser.add_argument("--manager")
    parser.add_argument("--output")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--skip-codex-cli-smoke", action="store_true")
    parser.add_argument("--pretty", action="store_true")
    args = parser.parse_args(argv)
    repo_root = Path(args.repo_root)
    output_path = (
        Path(args.output)
        if args.output
        else repo_root / "state" / DEFAULT_BROWSER_POST_APPLY_OUTPUT_PATH.name
    )
    policy_path = Path(args.policy) if args.policy else repo_root / DEFAULT_POLICY_PATH.name
    try:
        report = build_browser_profile_post_apply_smoke_report(
            repo_root=repo_root,
            codex_dir=Path(args.codex_dir) if args.codex_dir else None,
            policy_path=policy_path,
            inventory_path=Path(args.inventory) if args.inventory else None,
            manager_path=Path(args.manager) if args.manager else None,
            output_path=output_path,
            write=not args.dry_run,
            run_codex_cli=not args.skip_codex_cli_smoke,
        )
    except Exception as exc:
        print(json.dumps({"status": "error", "error": _exception_summary(exc)}, sort_keys=True))
        return 2
    _print_report(report, pretty=args.pretty)
    return 1 if report["status"] == "blocked" else 0


def _load_or_build_inventory(root: Path, path: Path | None, now: float) -> dict[str, Any]:
    if path:
        payload = _load_json_artifact(path, MCP_PROFILE_INVENTORY_SCHEMA_VERSION)
        data = payload["data"]
        return {
            "readable": payload["readable"],
            "schema_ok": payload["schema_ok"],
            "status": str(data.get("status") or "unavailable"),
            "artifact_path": str(path),
            "profiles": data.get("profiles") if isinstance(data.get("profiles"), list) else [],
            "summary": data.get("summary") if isinstance(data.get("summary"), dict) else {},
            "rollback_sources": (
                data.get("rollback_sources")
                if isinstance(data.get("rollback_sources"), list)
                else []
            ),
        }
    report = build_mcp_profile_inventory_graph_report(
        codex_dir=root,
        output_path=DEFAULT_INVENTORY_OUTPUT_PATH,
        write=False,
        now=now,
    )
    return {
        "readable": True,
        "schema_ok": report.get("schema_version") == MCP_PROFILE_INVENTORY_SCHEMA_VERSION,
        "status": str(report.get("status") or "unavailable"),
        "artifact_path": str(DEFAULT_INVENTORY_OUTPUT_PATH),
        "profiles": report.get("profiles") if isinstance(report.get("profiles"), list) else [],
        "summary": report.get("summary") if isinstance(report.get("summary"), dict) else {},
        "rollback_sources": (
            report.get("rollback_sources")
            if isinstance(report.get("rollback_sources"), list)
            else []
        ),
    }


def _mcp_server_config_index(root: Path) -> dict[str, dict[str, Any]]:
    index: dict[str, dict[str, Any]] = {}
    for _, path in _profile_files(root):
        try:
            data = tomllib.loads(path.read_text(encoding="utf-8"))
        except Exception:
            continue
        servers = data.get("mcp_servers") if isinstance(data, dict) else None
        if not isinstance(servers, dict):
            continue
        for name, config in servers.items():
            if isinstance(config, dict):
                index.setdefault(str(name), config)
    return index


def _apply_profile_row(
    root: Path,
    row: dict[str, Any],
    server_configs: dict[str, dict[str, Any]],
    clock: float,
) -> dict[str, Any]:
    source = Path(str(row.get("rollback_source") or ""))
    if not source.exists():
        return {"ok": False, "reason": "profile_source_missing"}
    if not _is_relative_to(source, root):
        return {"ok": False, "reason": "profile_source_outside_codex_dir"}
    try:
        data = tomllib.loads(source.read_text(encoding="utf-8"))
    except Exception:
        return {"ok": False, "reason": "profile_source_parse_failed"}
    if set(data) - {"mcp_servers"}:
        return {"ok": False, "reason": "profile_has_non_mcp_settings"}
    target_servers = _safe_string_list(row.get("target_servers"))
    missing = [name for name in target_servers if name not in server_configs]
    if missing:
        return {"ok": False, "reason": f"target_server_config_missing:{','.join(missing)}"}
    target_configs = {name: server_configs[name] for name in target_servers}
    if any(_config_has_env_values(config) for config in target_configs.values()):
        return {"ok": False, "reason": "target_server_has_env_values"}
    backup = source.with_name(f"{source.name}.bak-lazy-mcp-router-{int(clock)}")
    shutil.copy2(source, backup)
    source.write_text(_render_mcp_servers(target_servers, target_configs), encoding="utf-8")
    return {"ok": True, "source_path": str(source), "backup_path": str(backup)}


def _render_mcp_servers(
    target_servers: list[str],
    configs: dict[str, dict[str, Any]],
) -> str:
    rows: list[str] = []
    for server in target_servers:
        config = configs[server]
        rows.append(f'[mcp_servers."{server}"]')
        for key, value in sorted(config.items()):
            if key == "env":
                continue
            rows.append(f"{key} = {_toml_value(value)}")
        env = config.get("env")
        if isinstance(env, dict) and env:
            rows.append("")
            rows.append(f'[mcp_servers."{server}".env]')
            for key, value in sorted(env.items()):
                rows.append(f"{key} = {_toml_value(value)}")
        rows.append("")
    return "\n".join(rows).rstrip() + "\n"


def _toml_value(value: Any) -> str:
    if isinstance(value, str):
        return json.dumps(value)
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int | float):
        return str(value)
    if isinstance(value, list):
        return "[" + ", ".join(_toml_value(item) for item in value) + "]"
    if isinstance(value, dict):
        items = ", ".join(f"{key} = {_toml_value(item)}" for key, item in sorted(value.items()))
        return "{ " + items + " }"
    return json.dumps(str(value))


def _config_has_env_values(config: dict[str, Any]) -> bool:
    env = config.get("env")
    return isinstance(env, dict) and bool(env)


def _apply_failed_checks(
    dry_run: dict[str, Any],
    apply_errors: list[dict[str, str]],
    confirm_apply: bool,
) -> list[str]:
    failed = _safe_string_list(dry_run.get("failed_checks"))
    if confirm_apply:
        failed.extend(f"apply:{row['profile']}:{row['reason']}" for row in apply_errors)
    return sorted(set(failed))


def _apply_status(
    confirm_apply: bool,
    failed_checks: list[str],
    postflight: dict[str, Any],
) -> str:
    if failed_checks:
        return "blocked"
    if not confirm_apply:
        return "warn"
    summary = postflight.get("summary") if isinstance(postflight.get("summary"), dict) else {}
    if summary.get("drift_count") == 0 and summary.get("ready_action_count") == 0:
        return "verified"
    return "warn"


def _apply_rollback_note(backups: list[dict[str, str]], confirm_apply: bool) -> str:
    if not confirm_apply:
        return "Dry-run only. No Codex config was modified."
    if not backups:
        return "No profile was modified."
    return "Restore each source_path from its backup_path to roll back this apply."


def _is_relative_to(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
    except ValueError:
        return False
    return True


def _load_policy(path: Path) -> dict[str, Any]:
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return {
            "readable": False,
            "schema_ok": False,
            "schema_version": None,
            "profiles": {},
        }
    if not isinstance(data, dict):
        return {"readable": True, "schema_ok": False, "schema_version": None, "profiles": {}}
    profiles = data.get("profiles") if isinstance(data.get("profiles"), dict) else {}
    return {
        "readable": True,
        "schema_ok": data.get("schema_version") == MCP_PROFILE_POLICY_SCHEMA_VERSION,
        "schema_version": data.get("schema_version"),
        "profiles": _safe_policy_profiles(profiles),
    }


def _load_doctor(path: Path) -> dict[str, Any]:
    payload = _load_json_artifact(path, MCP_CHANGE_DOCTOR_SCHEMA_VERSION)
    data = payload["data"]
    return {
        "readable": payload["readable"],
        "schema_ok": payload["schema_ok"],
        "status": str(data.get("status") or "unavailable"),
        "failed_checks": _safe_string_list(data.get("failed_checks")),
        "warnings": _safe_string_list(data.get("warnings")),
    }


def _load_catalog(path: Path) -> dict[str, Any]:
    payload = _load_json_artifact(path, MCP_CAPABILITY_CATALOG_V1_SCHEMA_VERSION)
    data = payload["data"]
    summary = data.get("summary") if isinstance(data.get("summary"), dict) else {}
    return {
        "readable": payload["readable"],
        "schema_ok": payload["schema_ok"],
        "status": str(data.get("status") or "unavailable"),
        "failed_checks": _safe_string_list(data.get("failed_checks")),
        "warnings": _safe_string_list(data.get("warnings")),
        "tool_count": _safe_int(summary.get("tool_count")),
        "backend_count": _safe_int(summary.get("backend_count")),
    }


def _load_json_artifact(path: Path, expected_schema: str) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return {"readable": False, "schema_ok": False, "data": {}}
    schema_ok = isinstance(data, dict) and data.get("schema_version") == expected_schema
    return {
        "readable": True,
        "schema_ok": schema_ok,
        "data": data if isinstance(data, dict) else {},
    }


def _safe_policy_profiles(value: dict[str, Any]) -> dict[str, dict[str, Any]]:
    profiles = {}
    for name, item in sorted(value.items()):
        if not isinstance(item, dict):
            continue
        mode = str(item.get("mode") or "unmanaged")
        if mode not in MANAGED_MODES | OBSERVED_ONLY_MODES:
            mode = "unmanaged"
        profiles[str(name)] = {
            "mode": mode,
            "target_servers": _safe_string_list(item.get("target_servers")),
            "keep_direct": _safe_string_list(item.get("keep_direct")),
            "reason": str(item.get("reason") or ""),
        }
    return profiles


def _profiles_from_scan(
    scan: CodexScanResult,
    root: Path,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    grouped: dict[str, list[DiscoveredBackend]] = {}
    for backend in scan.backends:
        grouped.setdefault(backend.profile, []).append(backend)
    names = {profile for profile, _ in _profile_files(root)} | set(grouped)
    profiles = []
    flattened = []
    for name in sorted(names, key=lambda item: (item != "default", item)):
        backends = sorted(grouped.get(name, []), key=lambda row: row.server)
        source_file = _profile_source_file(name)
        servers = [_server_row(backend) for backend in backends]
        enabled_servers = [row["name"] for row in servers if row["enabled"]]
        profile = {
            "profile": name,
            "name": name,
            "source_file": source_file,
            "source_path": str(root / source_file),
            "command": "codex" if name == "default" else f"codex -p {name}",
            "enabled_server_count": len(enabled_servers),
            "server_count": len(servers),
            "enabled_servers": enabled_servers,
            "servers": servers,
        }
        profiles.append(profile)
        flattened.extend({**row, "profile": name} for row in servers)
    return profiles, flattened


def _server_row(backend: DiscoveredBackend) -> dict[str, Any]:
    url = urlsplit(backend.url or "")
    return {
        "name": backend.server,
        "backend_id": backend.backend_id,
        "enabled": backend.enabled_in_codex,
        "source_file": backend.source_file,
        "config_hash": backend.config_hash,
        "has_env": bool(backend.env_keys),
        "env_keys": list(backend.env_keys),
        "command_name": _command_name(backend.command),
        "args_count": max(len(backend.command) - 1, 0),
        "url_scheme": url.scheme.lower() or None,
        "url_host": url.hostname.lower() if url.hostname else None,
    }


def _profile_plan_rows(
    profiles: list[dict[str, Any]],
    policy_profiles: dict[str, dict[str, Any]],
) -> list[dict[str, Any]]:
    rows = []
    seen = set()
    for profile in sorted(
        profiles,
        key=lambda item: (item.get("profile") != "default", item.get("profile")),
    ):
        name = str(profile.get("profile") or profile.get("name") or "")
        seen.add(name)
        policy = policy_profiles.get(name)
        rows.append(_profile_plan_row(profile, policy))
    for name in sorted(set(policy_profiles) - seen):
        policy = policy_profiles[name]
        rows.append(
            {
                "profile": name,
                "mode": policy["mode"],
                "reason": policy["reason"],
                "current_servers": [],
                "target_servers": policy["target_servers"],
                "would_add": policy["target_servers"] if policy["mode"] == "managed" else [],
                "would_remove": [],
                "would_keep": [],
                "would_not_touch": [],
                "drift": policy["mode"] == "managed" and bool(policy["target_servers"]),
                "ready_to_apply": False,
                "apply_blocked_reason": "profile_missing",
                "rollback_source": None,
                "notes": ["profile defined in policy but config file is missing"],
            }
        )
    return rows


def _blocked_profile_rows(
    profiles: list[dict[str, Any]],
    policy_profiles: dict[str, dict[str, Any]],
) -> list[dict[str, Any]]:
    rows = []
    for profile in profiles:
        policy = policy_profiles.get(str(profile.get("profile") or profile.get("name") or ""))
        row = _profile_plan_row(profile, policy)
        row["ready_to_apply"] = False
        row["apply_blocked_reason"] = "hard_gate_failed"
        rows.append(row)
    return rows


def _profile_plan_row(
    profile: dict[str, Any],
    policy: dict[str, Any] | None,
) -> dict[str, Any]:
    name = str(profile.get("profile") or profile.get("name") or "")
    current = _safe_string_list(profile.get("enabled_servers"))
    source_path = _safe_text(profile.get("source_path"))
    source_file = _safe_text(profile.get("source_file"))
    env_keys = _profile_env_keys(profile)
    if not policy:
        return {
            "profile": name,
            "mode": "unmanaged",
            "reason": "profile has no policy entry",
            "current_servers": current,
            "env_keys": env_keys,
            "target_servers": [],
            "would_add": [],
            "would_remove": [],
            "would_keep": current,
            "would_not_touch": current,
            "drift": False,
            "ready_to_apply": False,
            "apply_blocked_reason": "profile_unmanaged",
            "rollback_source": source_path,
            "source_file": source_file,
            "notes": ["unmanaged profile; dry-run only observes it"],
        }
    mode = policy["mode"]
    if mode in OBSERVED_ONLY_MODES:
        return {
            "profile": name,
            "mode": mode,
            "reason": policy["reason"],
            "current_servers": current,
            "env_keys": env_keys,
            "target_servers": [],
            "would_add": [],
            "would_remove": [],
            "would_keep": [],
            "would_not_touch": current,
            "drift": False,
            "ready_to_apply": False,
            "apply_blocked_reason": "observed_only_profile",
            "rollback_source": source_path,
            "source_file": source_file,
            "notes": ["observed-only profile; no dry-run mutation proposed"],
        }
    target = policy["target_servers"]
    would_add = sorted(set(target) - set(current))
    would_remove = sorted(set(current) - set(target))
    would_keep = sorted(set(current) & set(target))
    protected_remove = sorted(set(would_remove) & set(policy["keep_direct"]))
    notes = []
    if protected_remove:
        notes.append(f"policy_keep_direct_conflict:{','.join(protected_remove)}")
    drift = bool(would_add or would_remove)
    return {
        "profile": name,
        "mode": mode,
        "reason": policy["reason"],
        "current_servers": current,
        "env_keys": env_keys,
        "target_servers": target,
        "keep_direct": policy["keep_direct"],
        "would_add": would_add,
        "would_remove": would_remove,
        "would_keep": would_keep,
        "would_not_touch": [],
        "drift": drift,
        "ready_to_apply": drift and not protected_remove,
        "apply_blocked_reason": "policy_keep_direct_conflict" if protected_remove else None,
        "rollback_source": source_path,
        "source_file": source_file,
        "notes": notes,
    }


def _manager_summary(profiles: list[dict[str, Any]], inventory: dict[str, Any]) -> dict[str, Any]:
    mode_counts = Counter(str(row.get("mode") or "unknown") for row in profiles)
    drift_rows = [row for row in profiles if row.get("drift") is True]
    ready_rows = [row for row in profiles if row.get("ready_to_apply") is True]
    return {
        "profile_count": len(profiles),
        "managed_count": mode_counts.get("managed", 0),
        "observed_only_count": mode_counts.get("observed_only", 0),
        "unmanaged_count": mode_counts.get("unmanaged", 0),
        "drift_count": len(drift_rows),
        "ready_action_count": len(ready_rows),
        "blocked_count": sum(bool(row.get("apply_blocked_reason")) for row in profiles),
        "would_add_count": sum(len(row.get("would_add") or []) for row in profiles),
        "would_remove_count": sum(len(row.get("would_remove") or []) for row in profiles),
        "default_servers": _safe_string_list(
            (inventory.get("summary") or {}).get("default_servers")
            if isinstance(inventory.get("summary"), dict)
            else []
        ),
        "target_action_profiles": [row["profile"] for row in ready_rows],
        "drift_profiles": [row["profile"] for row in drift_rows],
    }


def _manager_warnings(
    inventory: dict[str, Any],
    policy: dict[str, Any],
    doctor: dict[str, Any],
    catalog: dict[str, Any],
    profiles: list[dict[str, Any]],
) -> list[str]:
    warnings = []
    if inventory["status"] == "warn":
        warnings.append("inventory_warning_non_blocking")
    if doctor["status"] == "warn":
        warnings.append("doctor_warning_non_blocking")
    if catalog["status"] == "warn":
        warnings.append("catalog_warning_non_blocking")
    if any(row.get("mode") == "unmanaged" for row in profiles):
        warnings.append("unmanaged_profiles_present")
    if any(row.get("drift") for row in profiles):
        warnings.append("profile_drift_present")
    if any(row.get("mode") == "observed_only" for row in profiles):
        warnings.append("observed_only_profiles_present")
    if not policy["profiles"]:
        warnings.append("profile_policy_empty")
    return sorted(set(warnings))


def _next_recommendation(profiles: list[dict[str, Any]], failed_checks: list[str]) -> str:
    if failed_checks:
        return "fix_hard_gates_before_profile_changes"
    ready = [row["profile"] for row in profiles if row.get("ready_to_apply") is True]
    if ready:
        return "review_profile_dry_run_before_apply"
    return "freeze"


def _profile_action_index(profiles: list[dict[str, Any]], key: str) -> list[dict[str, Any]]:
    return [
        {"profile": row["profile"], "servers": list(row.get(key) or [])}
        for row in profiles
        if row.get(key)
    ]


def _profile_by_name(profiles: Any, name: str) -> dict[str, Any] | None:
    if not isinstance(profiles, list):
        return None
    for row in profiles:
        if isinstance(row, dict) and row.get("profile") == name:
            return row
    return None


def _post_apply_warnings(
    manager: dict[str, Any],
    codex_cli: dict[str, Any],
    expected_browser_servers: list[str],
) -> list[str]:
    warnings = []
    if manager.get("status") == "warn":
        warnings.append("profile_manager_warning_non_blocking")
    if codex_cli.get("status") == "error":
        warnings.append("codex_mcp_profile_cli_unavailable")
    if codex_cli.get("status") == "skipped":
        warnings.append("codex_mcp_profile_cli_skipped")
    visible = set(_safe_string_list(codex_cli.get("visible_expected_servers")))
    missing = sorted(set(expected_browser_servers) - visible)
    if codex_cli.get("status") == "ok" and missing:
        warnings.append("codex_mcp_profile_direct_tools_not_visible")
    return sorted(set(warnings))


def _codex_profile_mcp_list(profile: str) -> dict[str, Any]:
    command = ["codex", "-p", profile, "mcp", "list"]
    try:
        completed = subprocess.run(
            command,
            capture_output=True,
            check=False,
            text=True,
            timeout=20,
        )
    except Exception as exc:  # pragma: no cover - depends on host Codex CLI
        return {
            "status": "error",
            "command": command,
            "error": _exception_summary(exc),
            "returncode": None,
            "stdout": "",
            "stderr": "",
        }
    return {
        "status": "ok" if completed.returncode == 0 else "error",
        "command": command,
        "returncode": completed.returncode,
        "stdout": completed.stdout[:4000],
        "stderr": completed.stderr[:1000],
    }


def _codex_cli_skipped() -> dict[str, Any]:
    return {
        "status": "skipped",
        "command": [],
        "returncode": None,
        "stdout": "",
        "stderr": "",
    }


def _safe_codex_cli_result(
    result: dict[str, Any],
    expected_browser_servers: list[str],
) -> dict[str, Any]:
    stdout = str(result.get("stdout") or "")
    stderr = str(result.get("stderr") or "")
    visible = sorted(server for server in expected_browser_servers if server in stdout)
    missing = sorted(set(expected_browser_servers) - set(visible))
    return {
        "status": str(result.get("status") or "unknown"),
        "command": _safe_command_list(result.get("command")),
        "returncode": result.get("returncode"),
        "visible_expected_servers": visible,
        "missing_expected_servers": missing,
        "stdout_line_count": len(stdout.splitlines()),
        "stderr_line_count": len(stderr.splitlines()),
        "note": "Raw Codex CLI output intentionally omitted from artifact.",
    }


def _server_index(rows: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    index: dict[str, dict[str, Any]] = {}
    for row in rows:
        name = row["name"]
        profile = row["profile"]
        item = index.setdefault(
            name,
            {
                "name": name,
                "profiles": [],
                "enabled_count": 0,
                "disabled_count": 0,
                "has_env": False,
                "env_keys": [],
            },
        )
        if profile not in item["profiles"]:
            item["profiles"].append(profile)
        if row["enabled"]:
            item["enabled_count"] += 1
        else:
            item["disabled_count"] += 1
        item["has_env"] = item["has_env"] or row["has_env"]
        item["env_keys"] = sorted(set(item["env_keys"]) | set(row["env_keys"]))
    for item in index.values():
        item["profiles"].sort()
    return dict(sorted(index.items()))


def _inventory_warnings(
    scan: CodexScanResult,
    profiles: list[dict[str, Any]],
    files: list[tuple[str, Path]],
) -> list[str]:
    warnings = []
    if scan.diagnostics:
        warnings.append("codex_scan_diagnostics_present")
    missing_default = not any(name == "default" for name, _ in files)
    if missing_default:
        warnings.append("default_config_missing")
    if not profiles:
        warnings.append("no_codex_profiles_found")
    return sorted(set(warnings))


def _profile_files(root: Path) -> list[tuple[str, Path]]:
    rows = []
    default = root / "config.toml"
    if default.exists():
        rows.append(("default", default))
    rows.extend(
        (path.name[: -len(".config.toml")], path)
        for path in sorted(root.glob("*.config.toml"))
        if path.is_file()
    )
    return rows


def _rollback_sources(files: list[tuple[str, Path]]) -> list[dict[str, Any]]:
    rows = []
    for profile, path in files:
        rows.append(
            {
                "profile": profile,
                "path": str(path),
                "sha256": _file_sha256(path),
                "server_list_source": "mcp_servers table",
            }
        )
    return rows


def _profile_enabled_count(profiles: list[dict[str, Any]], name: str) -> int:
    for profile in profiles:
        if profile.get("profile") == name:
            return _safe_int(profile.get("enabled_server_count"))
    return 0


def _profile_enabled_servers(profiles: list[dict[str, Any]], name: str) -> list[str]:
    for profile in profiles:
        if profile.get("profile") == name:
            return _safe_string_list(profile.get("enabled_servers"))
    return []


def _profile_env_keys(profile: dict[str, Any]) -> list[str]:
    keys: set[str] = set()
    servers = profile.get("servers")
    if not isinstance(servers, list):
        return []
    for server in servers:
        if not isinstance(server, dict):
            continue
        keys.update(_safe_string_list(server.get("env_keys")))
    return sorted(keys)


def _profile_source_file(name: str) -> str:
    if name == "default":
        return "config.toml"
    return f"{name}.config.toml"


def _safe_diagnostic(item: Any) -> dict[str, str]:
    return {
        "severity": str(getattr(item, "severity", "")),
        "code": str(getattr(item, "code", "")),
        "message": str(getattr(item, "message", "")),
        "source_file": str(getattr(item, "source_file", "")),
    }


def _command_name(command: list[str]) -> str | None:
    if not command:
        return None
    return Path(str(command[0])).name


def _path_readable(path: Path) -> bool:
    try:
        with path.open("rb"):
            return True
    except Exception:
        return False


def _file_sha256(path: Path) -> str | None:
    try:
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
    except Exception:
        return None
    return f"sha256:{digest}"


def _safe_string_list(value: Any) -> list[str]:
    if not isinstance(value, list | tuple | set):
        return []
    return sorted(str(item) for item in value if item)


def _safe_command_list(value: Any) -> list[str]:
    if not isinstance(value, list | tuple):
        return []
    return [str(item) for item in value if item]


def _safe_text(value: Any) -> str | None:
    if value in (None, ""):
        return None
    return str(value)[:500]


def _safe_int(value: Any) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def _artifact_secret_clean(report: dict[str, Any]) -> bool:
    text = json.dumps(report, ensure_ascii=False, sort_keys=True)
    return not any(fragment in text for fragment in SECRET_FRAGMENTS)


def _print_report(report: dict[str, Any], *, pretty: bool) -> None:
    print(
        json.dumps(
            report,
            ensure_ascii=False,
            sort_keys=True,
            indent=2 if pretty else None,
            separators=None if pretty else (",", ":"),
        )
    )


def _iso_utc(ts: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))
