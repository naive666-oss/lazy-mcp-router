from __future__ import annotations

import argparse
import json
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from lazy_mcp_router.codex_config import scan_codex_configs
from lazy_mcp_router.router_config import RouterBackendSettings, load_router_config
from lazy_mcp_router.runtime_freeze_gate import (
    DEFAULT_PJ_MCP_LAZY_V2_URL,
    DEFAULT_REPO_ROOT,
    DEFAULT_ROUTER_BASE_URL,
    EXPECTED_DEFAULT_SERVERS,
    _fetch_json,
)

MCP_CHANGE_DOCTOR_SCHEMA_VERSION = "step10.36.mcp_change_doctor.v1"
DEFAULT_OUTPUT_PATH = DEFAULT_REPO_ROOT / "state" / "step10.36-mcp-change-doctor.json"
READ_RISK_VALUES = {"read", "readonly", "read-only", "safe"}
WRITE_RISK_VALUES = {"write", "mutate", "delete", "post", "publish", "trade", "external_write"}
BROWSER_GUI_KEYWORDS = (
    "browseros",
    "browser",
    "playwright",
    "chrome",
    "chrome-devtools",
    "devtools",
    "gui",
    "session",
)

JsonFetcher = Callable[[str], dict[str, Any]]


def build_mcp_change_doctor_report(
    *,
    repo_root: Path = DEFAULT_REPO_ROOT,
    codex_dir: Path = Path("/home/crazy/.codex"),
    router_base_url: str = DEFAULT_ROUTER_BASE_URL,
    pj_url: str = DEFAULT_PJ_MCP_LAZY_V2_URL,
    output_path: Path = DEFAULT_OUTPUT_PATH,
    write: bool = True,
    fetch_json: JsonFetcher | None = None,
    now: float | None = None,
) -> dict[str, Any]:
    clock = time.time() if now is None else now
    fetch = fetch_json or _fetch_json
    scan = scan_codex_configs(codex_dir)
    settings = load_router_config(repo_root / "router.config.toml")
    default_servers = sorted(
        backend.server
        for backend in scan.backends
        if backend.profile == "default" and backend.enabled_in_codex
    )
    router = _collect_router(router_base_url, fetch)
    pj_monitor = _collect_pj_monitor(pj_url, fetch)
    profile_findings = _profile_findings(scan)
    router_summary = _router_backend_summary(settings.backends)
    evidence = _evidence_artifacts(repo_root)
    checks = _checks(
        default_servers=default_servers,
        router=router,
        pj_monitor=pj_monitor,
        router_backends=settings.backends,
        diagnostics=[item.__dict__ for item in scan.diagnostics],
    )
    failed_checks = [name for name, ok in checks.items() if ok is not True]
    warnings = _warnings(evidence, router)
    status = "blocked" if failed_checks else "warn" if warnings else "verified"
    report = {
        "schema_version": MCP_CHANGE_DOCTOR_SCHEMA_VERSION,
        "step": "10.36",
        "status": status,
        "generated_at": _iso_utc(clock),
        "ts": clock,
        "mode": "read_only_mcp_change_sop_doctor",
        "output_path": str(output_path),
        "checks": checks,
        "failed_checks": failed_checks,
        "warnings": warnings,
        "default_mcp_servers": default_servers,
        "expected_default_mcp_servers": EXPECTED_DEFAULT_SERVERS,
        "router": router,
        "pj_monitor": pj_monitor,
        "router_backend_summary": router_summary,
        "profile_findings": profile_findings,
        "sop_findings": _sop_findings(
            default_servers=default_servers,
            router_backends=settings.backends,
            router=router,
            pj_monitor=pj_monitor,
            diagnostics=[item.__dict__ for item in scan.diagnostics],
        ),
        "evidence_artifacts": evidence,
        "artifact_secret_clean": True,
        "next_recommendation": _next_recommendation(failed_checks, warnings),
    }
    report["artifact_secret_clean"] = _artifact_secret_clean(report)
    if not report["artifact_secret_clean"] and "artifact_secret_clean" not in failed_checks:
        report["checks"]["artifact_secret_clean"] = False
        report["failed_checks"].append("artifact_secret_clean")
        report["status"] = "blocked"
        report["next_recommendation"] = "stop"
    if write:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(
            json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
    return report


def main(
    argv: list[str] | None = None,
    *,
    fetch_json: JsonFetcher | None = None,
) -> int:
    parser = argparse.ArgumentParser(prog="mcp_change_doctor")
    parser.add_argument("--repo-root", default=str(DEFAULT_REPO_ROOT))
    parser.add_argument("--codex-dir", default="/home/crazy/.codex")
    parser.add_argument("--router-url", default=DEFAULT_ROUTER_BASE_URL)
    parser.add_argument("--pj-url", default=DEFAULT_PJ_MCP_LAZY_V2_URL)
    parser.add_argument("--output")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--pretty", action="store_true")
    args = parser.parse_args(argv)
    repo_root = Path(args.repo_root)
    output_path = (
        Path(args.output) if args.output else repo_root / "state" / DEFAULT_OUTPUT_PATH.name
    )

    try:
        report = build_mcp_change_doctor_report(
            repo_root=repo_root,
            codex_dir=Path(args.codex_dir),
            router_base_url=args.router_url,
            pj_url=args.pj_url,
            output_path=output_path,
            write=not args.dry_run,
            fetch_json=fetch_json,
        )
    except Exception as exc:
        payload = {
            "schema_version": MCP_CHANGE_DOCTOR_SCHEMA_VERSION,
            "step": "10.36",
            "status": "error",
            "error": _exception_summary(exc),
        }
        print(
            json.dumps(
                payload,
                ensure_ascii=False,
                sort_keys=True,
                indent=2 if args.pretty else None,
                separators=None if args.pretty else (",", ":"),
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


def _checks(
    *,
    default_servers: list[str],
    router: dict[str, Any],
    pj_monitor: dict[str, Any],
    router_backends: dict[str, RouterBackendSettings],
    diagnostics: list[dict[str, Any]],
) -> dict[str, bool]:
    endpoint_ok = all(row["ok"] is True for row in router.get("endpoint_status", {}).values())
    return {
        "codex_config_parse_ok": not any(item.get("severity") == "crit" for item in diagnostics),
        "default_exact_surface": default_servers == EXPECTED_DEFAULT_SERVERS,
        "router_endpoints_ok": endpoint_ok,
        "router_healthz_ok": router.get("health_ok") is True,
        "router_status_ok": router.get("router_status") == "ok",
        "router_no_failed_or_blocked": router.get("failed_or_blocked_backend_ids") == [],
        "pj_monitor_ok": pj_monitor.get("ok") is True and pj_monitor.get("status") == "ok",
        "no_browser_gui_runtime_backends": _browser_gui_runtime_backends(router_backends) == [],
        "no_unknown_runtime_backends": _unknown_runtime_backends(router_backends) == [],
        "no_write_runtime_backends": _write_runtime_backends(router_backends) == [],
        "artifact_secret_clean": True,
    }


def _collect_router(base_url: str, fetch: JsonFetcher) -> dict[str, Any]:
    endpoints = {
        "/healthz": _safe_fetch(fetch, f"{base_url}/healthz"),
        "/status": _safe_fetch(fetch, f"{base_url}/status"),
        "/backends": _safe_fetch(fetch, f"{base_url}/backends"),
        "/capabilities": _safe_fetch(fetch, f"{base_url}/capabilities"),
    }
    backends = _items(endpoints["/backends"].get("payload"))
    failed_or_blocked = sorted(
        str(item.get("backend_id"))
        for item in backends
        if item.get("backend_id") and item.get("state") in {"FAILED", "BLOCKED"}
    )
    missing_env = sorted(
        {str(key) for item in backends for key in (item.get("missing_env_keys") or []) if key}
    )
    status_payload = endpoints["/status"].get("payload", {})
    return {
        "base_url": base_url,
        "endpoint_status": {
            path: {"ok": row["ok"], "error": row["error"]} for path, row in endpoints.items()
        },
        "health_ok": endpoints["/healthz"].get("payload", {}).get("ok") is True,
        "router_status": status_payload.get("router_status"),
        "receipt_log_enabled": status_payload.get("receipt_log_enabled") is True,
        "receipt_count": status_payload.get("receipt_count"),
        "backend_count": len(backends),
        "failed_or_blocked_backend_ids": failed_or_blocked,
        "missing_env_keys": missing_env,
    }


def _collect_pj_monitor(url: str, fetch: JsonFetcher) -> dict[str, Any]:
    row = _safe_fetch(fetch, url)
    payload = row.get("payload", {})
    summary = payload.get("summary") if isinstance(payload.get("summary"), dict) else {}
    return {
        "url": url,
        "ok": row["ok"],
        "error": row["error"],
        "status": payload.get("status") or summary.get("status"),
        "default_enabled_count": payload.get("default_enabled_count")
        or summary.get("default_enabled_count"),
        "default_budget_status": payload.get("default_budget_status")
        or payload.get("budget_status")
        or summary.get("default_budget_status")
        or summary.get("budget_status"),
    }


def _profile_findings(scan) -> list[dict[str, Any]]:
    rows = []
    for backend in sorted(scan.backends, key=lambda item: (item.profile, item.server)):
        rows.append(
            {
                "profile": backend.profile,
                "server": backend.server,
                "backend_id": backend.backend_id,
                "enabled_in_codex": backend.enabled_in_codex,
                "source_file": Path(backend.source_file).name,
                "env_keys": list(backend.env_keys),
                "placement": "default" if backend.profile == "default" else "profile-direct",
            }
        )
    return rows


def _router_backend_summary(
    router_backends: dict[str, RouterBackendSettings],
) -> list[dict[str, Any]]:
    rows = []
    for backend_id, row in sorted(router_backends.items()):
        rows.append(
            {
                "backend_id": backend_id,
                "enabled": row.enabled,
                "runtime_enabled": row.runtime_enabled,
                "allowed_tools": sorted(row.allowed_tools),
                "tool_risks": {key: row.tool_risks[key] for key in sorted(row.tool_risks)},
                "required_env": sorted(row.required_env),
                "env_allowlist": sorted(row.env_allowlist),
                "allow_unknown_tools": row.allow_unknown_tools,
                "allow_write_tools": row.allow_write_tools,
            }
        )
    return rows


def _evidence_artifacts(repo_root: Path) -> dict[str, dict[str, Any]]:
    return {
        "refresh": _artifact_status(repo_root / "state" / "step10.31-refresh-latest.json"),
        "stability_seal": _artifact_status(repo_root / "state" / "step10.33-stability-seal.json"),
    }


def _artifact_status(path: Path) -> dict[str, Any]:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {"path": str(path), "present": False, "status": "missing"}
    except Exception as exc:
        return {
            "path": str(path),
            "present": True,
            "status": "unreadable",
            "error": _exception_summary(exc),
        }
    row = {
        "path": str(path),
        "present": True,
        "status": str(payload.get("status") or payload.get("schema_version") or "unknown"),
    }
    failed_checks = payload.get("failed_checks")
    if isinstance(failed_checks, list):
        row["failed_checks"] = [str(item) for item in failed_checks]
    freeze_gate = payload.get("freeze_gate") if isinstance(payload.get("freeze_gate"), dict) else {}
    freeze_failed = freeze_gate.get("failed_checks")
    if isinstance(freeze_failed, list):
        row["freeze_gate_failed_checks"] = [str(item) for item in freeze_failed]
    shadow_profile = (
        freeze_gate.get("shadow_profile")
        if isinstance(freeze_gate.get("shadow_profile"), dict)
        else {}
    )
    if shadow_profile:
        row["shadow_profile_status"] = shadow_profile.get("status")
        row["shadow_profile_freshness_status"] = shadow_profile.get("freshness_status")
    return row


def _warnings(evidence: dict[str, dict[str, Any]], router: dict[str, Any]) -> list[str]:
    warnings: list[str] = []
    refresh = evidence["refresh"]
    stability_seal = evidence["stability_seal"]
    if not refresh.get("present"):
        warnings.append("refresh_artifact_present")
    elif _is_nonblocking_shadow_refresh_warning(refresh):
        warnings.append("refresh_shadow_refresh_warning")
    elif refresh.get("status") != "verified":
        warnings.append("refresh_artifact_verified")
    if not stability_seal.get("present"):
        warnings.append("stability_seal_present")
    elif stability_seal.get("status") != "verified":
        warnings.append("stability_seal_verified")
    if router.get("receipt_log_enabled") is not True:
        warnings.append("receipt_disk_logging_enabled")
    return warnings


def _is_nonblocking_shadow_refresh_warning(refresh: dict[str, Any]) -> bool:
    return (
        refresh.get("status") == "blocked"
        and refresh.get("failed_checks") == ["step10_29_verified"]
        and refresh.get("freeze_gate_failed_checks") == ["shadow_refresh_ok"]
        and refresh.get("shadow_profile_status") == "ready"
        and refresh.get("shadow_profile_freshness_status") == "fresh"
    )


def _sop_findings(
    *,
    default_servers: list[str],
    router_backends: dict[str, RouterBackendSettings],
    router: dict[str, Any],
    pj_monitor: dict[str, Any],
    diagnostics: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    if default_servers != EXPECTED_DEFAULT_SERVERS:
        findings.append(
            {
                "severity": "blocked",
                "code": "default_surface_drift",
                "message": "default profile must stay lazy-mcp-router only",
                "evidence": {"actual": default_servers, "expected": EXPECTED_DEFAULT_SERVERS},
            }
        )
    for backend_id in _browser_gui_runtime_backends(router_backends):
        findings.append(
            {
                "severity": "blocked",
                "code": "browser_gui_runtime_backend",
                "backend_id": backend_id,
                "message": "browser, GUI, and session-heavy MCP must stay direct",
            }
        )
    for backend_id in _unknown_runtime_backends(router_backends):
        findings.append(
            {
                "severity": "blocked",
                "code": "unknown_tools_runtime_backend",
                "backend_id": backend_id,
                "message": "runtime backend must not allow unknown tools",
            }
        )
    for backend_id in _write_runtime_backends(router_backends):
        findings.append(
            {
                "severity": "blocked",
                "code": "write_risk_runtime_backend",
                "backend_id": backend_id,
                "message": "write-risk backend needs explicit policy before runtime approval",
            }
        )
    if router.get("failed_or_blocked_backend_ids"):
        findings.append(
            {
                "severity": "blocked",
                "code": "router_failed_or_blocked_backend",
                "backend_ids": router["failed_or_blocked_backend_ids"],
            }
        )
    if pj_monitor.get("status") != "ok":
        findings.append({"severity": "blocked", "code": "pj_monitor_unhealthy"})
    for item in diagnostics:
        if item.get("severity") == "crit":
            findings.append(
                {
                    "severity": "blocked",
                    "code": str(item.get("code")),
                    "message": str(item.get("message")),
                    "source_file": str(item.get("source_file")),
                }
            )
    return findings


def _browser_gui_runtime_backends(
    router_backends: dict[str, RouterBackendSettings],
) -> list[str]:
    return sorted(
        backend_id
        for backend_id, row in router_backends.items()
        if row.enabled and row.runtime_enabled and _looks_browser_gui(backend_id)
    )


def _unknown_runtime_backends(
    router_backends: dict[str, RouterBackendSettings],
) -> list[str]:
    return sorted(
        backend_id
        for backend_id, row in router_backends.items()
        if row.enabled and row.runtime_enabled and row.allow_unknown_tools
    )


def _write_runtime_backends(
    router_backends: dict[str, RouterBackendSettings],
) -> list[str]:
    rows: list[str] = []
    for backend_id, row in router_backends.items():
        if not (row.enabled and row.runtime_enabled):
            continue
        risk_values = {str(value).lower() for value in row.tool_risks.values()}
        has_write_risk = bool(risk_values - READ_RISK_VALUES)
        if row.allow_write_tools or risk_values & WRITE_RISK_VALUES or has_write_risk:
            rows.append(backend_id)
    return sorted(rows)


def _looks_browser_gui(value: str) -> bool:
    normalized = value.lower().replace("_", "-")
    return any(keyword in normalized for keyword in BROWSER_GUI_KEYWORDS)


def _next_recommendation(failed_checks: list[str], warnings: list[str]) -> str:
    if failed_checks:
        return "stop"
    if "refresh_artifact_present" in warnings or "refresh_artifact_verified" in warnings:
        return "refresh"
    if "stability_seal_present" in warnings or "stability_seal_verified" in warnings:
        return "stability_seal"
    return "freeze"


def _artifact_secret_clean(report: dict[str, Any]) -> bool:
    text = json.dumps(report, ensure_ascii=False, sort_keys=True)
    forbidden_fragments = (
        "SECRET_VALUE",
        "SHOULD_NOT_LEAK",
        "sk-",
        "ghp_",
        "xoxb-",
    )
    return not any(fragment in text for fragment in forbidden_fragments)


def _safe_fetch(fetch: JsonFetcher, url: str) -> dict[str, Any]:
    try:
        return {"ok": True, "payload": fetch(url), "error": None}
    except Exception as exc:
        return {"ok": False, "payload": {}, "error": _exception_summary(exc)}


def _items(payload: Any) -> list[dict[str, Any]]:
    if isinstance(payload, dict) and isinstance(payload.get("items"), list):
        return [item for item in payload["items"] if isinstance(item, dict)]
    if isinstance(payload, list):
        return [item for item in payload if isinstance(item, dict)]
    return []


def _exception_summary(exc: Exception) -> str:
    text = str(exc).strip() or type(exc).__name__
    return f"{type(exc).__name__}: {text}"[:240]


def _iso_utc(ts: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))


if __name__ == "__main__":
    raise SystemExit(main())
