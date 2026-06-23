from __future__ import annotations

import argparse
import json
import time
import tomllib
from pathlib import Path
from typing import Any

from lazy_mcp_router.mcp_capability_catalog import (
    MCP_CAPABILITY_CATALOG_SCHEMA_VERSION,
    SECRET_FRAGMENTS,
)
from lazy_mcp_router.mcp_change_doctor import MCP_CHANGE_DOCTOR_SCHEMA_VERSION, _exception_summary
from lazy_mcp_router.policy_pack import classify_server
from lazy_mcp_router.runtime_freeze_gate import DEFAULT_REPO_ROOT

MCP_ONBOARDING_WIZARD_SCHEMA_VERSION = "step10.38.mcp_onboarding_wizard.v1"
DEFAULT_OUTPUT_PATH = DEFAULT_REPO_ROOT / "state" / "step10.38-mcp-onboarding-wizard.json"
DEFAULT_DOCTOR_PATH = DEFAULT_REPO_ROOT / "state" / "step10.36-mcp-change-doctor.json"
DEFAULT_CATALOG_PATH = DEFAULT_REPO_ROOT / "state" / "step10.37-mcp-capability-catalog.json"


def build_mcp_onboarding_wizard_report(
    *,
    repo_root: Path = DEFAULT_REPO_ROOT,
    candidate_config: Path,
    output_path: Path = DEFAULT_OUTPUT_PATH,
    doctor_path: Path | None = None,
    catalog_path: Path | None = None,
    write: bool = True,
    now: float | None = None,
) -> dict[str, Any]:
    clock = time.time() if now is None else now
    doctor = _load_doctor(doctor_path or repo_root / "state" / DEFAULT_DOCTOR_PATH.name)
    catalog = _load_catalog(catalog_path or repo_root / "state" / DEFAULT_CATALOG_PATH.name)
    candidate = _load_candidate(candidate_config)
    checks = {
        "doctor_readable": doctor["readable"],
        "doctor_schema": doctor["schema_ok"],
        "doctor_has_no_failed_checks": doctor["failed_checks"] == [],
        "catalog_readable": catalog["readable"],
        "catalog_schema": catalog["schema_ok"],
        "catalog_not_blocked": catalog["status"] != "blocked",
        "candidate_config_readable": candidate["readable"],
        "candidate_has_mcp_servers": bool(candidate["servers"]),
        "artifact_secret_clean": True,
    }
    failed_checks = [name for name, ok in checks.items() if ok is not True]
    detected_servers = [] if failed_checks else _classify_servers(candidate["servers"], catalog)
    warnings = _warnings(detected_servers, doctor, catalog)
    status = "blocked" if failed_checks else "warn" if warnings else "verified"
    report = {
        "schema_version": MCP_ONBOARDING_WIZARD_SCHEMA_VERSION,
        "step": "10.38",
        "status": status,
        "generated_at": _iso_utc(clock),
        "ts": clock,
        "mode": "dry_run_only",
        "candidate_config": str(candidate_config),
        "output_path": str(output_path),
        "checks": checks,
        "failed_checks": failed_checks,
        "warnings": warnings,
        "doctor": {
            "status": doctor["status"],
            "failed_checks": doctor["failed_checks"],
            "next_recommendation": doctor["next_recommendation"],
        },
        "catalog": {
            "status": catalog["status"],
            "failed_checks": catalog["failed_checks"],
            "capability_count": len(catalog["capabilities"]),
        },
        "detected_servers": detected_servers,
        "would_add": [
            _server_addition(row)
            for row in detected_servers
            if row["recommendation"] == "router_candidate"
        ],
        "would_keep": [
            row["server"]
            for row in detected_servers
            if row["recommendation"] == "dedicated_profile_direct"
        ],
        "would_not_touch": [
            row["server"]
            for row in detected_servers
            if row["recommendation"] in {"disabled_observed", "manual_review"}
        ],
        "proposed_diff_summary": _diff_summary(detected_servers),
        "rollback_note": "Dry-run only. No Codex, router, PM2, or secret config was modified.",
        "next_commands": _next_commands(detected_servers),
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


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="mcp_onboarding_wizard")
    parser.add_argument("--repo-root", default=str(DEFAULT_REPO_ROOT))
    parser.add_argument("--candidate-config", required=True)
    parser.add_argument("--output")
    parser.add_argument("--doctor")
    parser.add_argument("--catalog")
    parser.add_argument("--pretty", action="store_true")
    args = parser.parse_args(argv)
    repo_root = Path(args.repo_root)
    output_path = (
        Path(args.output) if args.output else repo_root / "state" / DEFAULT_OUTPUT_PATH.name
    )
    try:
        report = build_mcp_onboarding_wizard_report(
            repo_root=repo_root,
            candidate_config=Path(args.candidate_config),
            output_path=output_path,
            doctor_path=Path(args.doctor) if args.doctor else None,
            catalog_path=Path(args.catalog) if args.catalog else None,
        )
    except Exception as exc:
        print(
            json.dumps(
                {"status": "error", "error": _redact(str(_exception_summary(exc)))},
                sort_keys=True,
            )
        )
        return 2
    print(
        json.dumps(
            report,
            ensure_ascii=False,
            sort_keys=True,
            indent=2 if args.pretty else None,
            separators=None if args.pretty else (",", ":"),
        )
    )
    return 1 if report["status"] == "blocked" else 0


def _load_doctor(path: Path) -> dict[str, Any]:
    payload = _load_json_artifact(path, MCP_CHANGE_DOCTOR_SCHEMA_VERSION)
    return {
        "readable": payload["readable"],
        "schema_ok": payload["schema_ok"],
        "status": payload["data"].get("status", "unavailable"),
        "failed_checks": _safe_string_list(payload["data"].get("failed_checks")),
        "next_recommendation": str(payload["data"].get("next_recommendation") or "unknown"),
    }


def _load_catalog(path: Path) -> dict[str, Any]:
    payload = _load_json_artifact(path, MCP_CAPABILITY_CATALOG_SCHEMA_VERSION)
    data = payload["data"]
    return {
        "readable": payload["readable"],
        "schema_ok": payload["schema_ok"],
        "status": str(data.get("status") or "unavailable"),
        "failed_checks": _safe_string_list(data.get("failed_checks")),
        "capabilities": (
            data.get("capabilities") if isinstance(data.get("capabilities"), list) else []
        ),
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


def _load_candidate(path: Path) -> dict[str, Any]:
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return {"readable": False, "servers": {}}
    servers = data.get("mcp_servers") if isinstance(data, dict) else None
    if not isinstance(servers, dict):
        return {"readable": True, "servers": {}}
    return {
        "readable": True,
        "servers": {str(name): row for name, row in servers.items() if isinstance(row, dict)},
    }


def _classify_servers(
    servers: dict[str, dict[str, Any]],
    catalog: dict[str, Any],
) -> list[dict[str, Any]]:
    rows = []
    existing_names = {
        str(item.get("backend_id") or "").split("::")[-1]
        for item in catalog["capabilities"]
        if isinstance(item, dict)
    }
    for server, config in sorted(servers.items()):
        policy = classify_server(server, config)
        row = {
            "server": server,
            "classification": policy.classification,
            "recommendation": policy.recommendation,
            "risk_tier": policy.risk_tier,
            "approval_required": policy.approval_required,
            "required_smoke": policy.required_smoke,
            "env_keys": _env_keys(config),
            "would_add": policy.recommendation == "router_candidate",
            "would_keep": policy.recommendation == "dedicated_profile_direct",
            "would_not_touch": policy.recommendation in {"disabled_observed", "manual_review"},
            "proposed_diff_summary": _server_diff_summary(server, policy.recommendation),
            "rollback_note": "No rollback needed until an apply step writes config.",
            "reason": policy.reason,
            "next_command": _server_next_command(server, policy.recommendation),
            "already_known": server in existing_names,
        }
        rows.append(row)
    return rows


def _env_keys(config: dict[str, Any]) -> list[str]:
    env = config.get("env")
    if not isinstance(env, dict):
        return []
    return sorted(str(key) for key in env)


def _server_addition(row: dict[str, Any]) -> dict[str, str]:
    return {
        "server": row["server"],
        "target": "lazy-mcp-router backend config",
        "mode": "disabled until smoke passes",
    }


def _diff_summary(rows: list[dict[str, Any]]) -> dict[str, int]:
    return {
        "router_candidate_count": sum(row["recommendation"] == "router_candidate" for row in rows),
        "dedicated_direct_count": sum(
            row["recommendation"] == "dedicated_profile_direct" for row in rows
        ),
        "manual_review_count": sum(row["recommendation"] == "manual_review" for row in rows),
        "disabled_observed_count": sum(
            row["recommendation"] == "disabled_observed" for row in rows
        ),
    }


def _server_diff_summary(server: str, recommendation: str) -> str:
    if recommendation == "router_candidate":
        return (
            f"Would propose {server} as disabled router backend candidate; no config write in v0."
        )
    if recommendation == "dedicated_profile_direct":
        return f"Would keep {server} direct in a dedicated profile; not a router backend."
    return f"Would not touch {server}; manual review or observed/disabled mode required."


def _server_next_command(server: str, recommendation: str) -> str:
    if recommendation == "router_candidate":
        return (
            f"Review proposed backend for {server}, then run "
            "scripts/mcp_change_doctor --pretty after any apply."
        )
    if recommendation == "dedicated_profile_direct":
        return f"Create or update a dedicated Codex profile for {server}; keep default unchanged."
    return f"Open manual review for {server}; do not runtime approve in router yet."


def _next_commands(rows: list[dict[str, Any]]) -> list[str]:
    if not rows:
        return []
    return [
        "scripts/mcp_capability_catalog --pretty",
        "scripts/mcp_change_doctor --pretty",
        "Review generated dry-run diff before any apply step.",
    ]


def _warnings(
    rows: list[dict[str, Any]],
    doctor: dict[str, Any],
    catalog: dict[str, Any],
) -> list[str]:
    warnings = []
    if doctor["status"] == "warn":
        warnings.append("doctor_warning_non_blocking")
    if catalog["status"] == "warn":
        warnings.append("catalog_warning_non_blocking")
    if any(row["approval_required"] for row in rows):
        warnings.append("manual_approval_required")
    if any(row["recommendation"] == "dedicated_profile_direct" for row in rows):
        warnings.append("direct_profile_candidate_present")
    return warnings


def _safe_string_list(value: Any) -> list[str]:
    if not isinstance(value, list):
        return []
    return sorted(str(item) for item in value if item)


def _artifact_secret_clean(report: dict[str, Any]) -> bool:
    text = json.dumps(report, ensure_ascii=False)
    return not any(fragment in text for fragment in SECRET_FRAGMENTS)


def _redact(value: str) -> str:
    text = str(value)
    for fragment in SECRET_FRAGMENTS:
        text = text.replace(fragment, "[redacted]")
    return text


def _iso_utc(ts: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))


if __name__ == "__main__":
    raise SystemExit(main())
