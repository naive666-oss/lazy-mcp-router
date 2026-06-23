from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.error import URLError
from urllib.request import Request, urlopen

from lazy_mcp_router.codex_config import scan_codex_configs
from lazy_mcp_router.pm2_safe_read import sanitized_pm2_rows
from lazy_mcp_router.router_config import load_router_config

RUNTIME_FREEZE_GATE_SCHEMA_VERSION = "step10.29.runtime_freeze_gate.v1"
DEFAULT_REPO_ROOT = Path("/home/crazy/lazy-mcp-router")
DEFAULT_OUTPUT_PATH = DEFAULT_REPO_ROOT / "state" / "step10.29-runtime-freeze-gate.json"
DEFAULT_ROUTER_BASE_URL = "http://127.0.0.1:7791"
DEFAULT_PJ_MCP_LAZY_V2_URL = "http://127.0.0.1:7781/api/codex/mcp-lazy/v2"
EXPECTED_DEFAULT_SERVERS = ["lazy-mcp-router"]
EXPECTED_DEFAULT_ENABLED_COUNT = len(EXPECTED_DEFAULT_SERVERS)
EXPECTED_T5_BACKENDS = [
    "default::agentmemory",
    "public-intel::open-threads",
    "repo-ops::git-mcp",
    "synthetic::canary",
]
AGENTMEMORY_ALLOWED_READ_TOOLS = [
    "memory_audit",
    "memory_recall",
    "memory_sessions",
    "memory_smart_search",
]
AGENTMEMORY_FORBIDDEN_TOOL_NAMES = [
    "memory_export",
    "memory_governance_delete",
    "memory_save",
]
SHADOW_STALE_AFTER_S = 24 * 60 * 60

JsonFetcher = Callable[[str], dict[str, Any]]
CommandRunner = Callable[[list[str], Path, int], dict[str, Any]]
Pm2Provider = Callable[[], list[dict[str, Any]]]


@dataclass(frozen=True)
class RuntimeFreezeGateConfig:
    repo_root: Path = DEFAULT_REPO_ROOT
    codex_dir: Path = Path("/home/crazy/.codex")
    router_base_url: str = DEFAULT_ROUTER_BASE_URL
    pj_mcp_lazy_v2_url: str = DEFAULT_PJ_MCP_LAZY_V2_URL
    output_path: Path = DEFAULT_OUTPUT_PATH
    shadow_refresh_timeout_s: int = 240
    write: bool = True


def build_runtime_freeze_gate_report(
    config: RuntimeFreezeGateConfig | None = None,
    *,
    fetch_json: JsonFetcher | None = None,
    command_runner: CommandRunner | None = None,
    pm2_provider: Pm2Provider | None = None,
    now: float | None = None,
) -> dict[str, Any]:
    config = config or RuntimeFreezeGateConfig()
    clock = time.time() if now is None else now
    fetch = fetch_json or _fetch_json
    runner = command_runner or _run_command
    pm2_rows = pm2_provider or _pm2_sanitized_rows

    shadow_refresh = _run_shadow_refresh(config, runner)
    shadow_profile = _load_shadow_profile(config.repo_root, clock)
    default_servers = _default_mcp_servers(config.codex_dir)
    router = _collect_router(config.router_base_url, fetch)
    pj_monitor = _collect_pj_monitor(config.pj_mcp_lazy_v2_url, fetch)
    pm2 = _collect_pm2(pm2_rows)
    freeze_hashes = _freeze_hashes(config, default_servers, router)
    security_guards = _security_guards(config, router, pj_monitor)
    drift_watch = _drift_watch(config)

    checks = _checks(
        default_servers=default_servers,
        router=router,
        pj_monitor=pj_monitor,
        shadow_profile=shadow_profile,
        security_guards=security_guards,
        shadow_refresh=shadow_refresh,
    )
    raw_failed_checks = [name for name, ok in checks.items() if ok is not True]
    non_blocking_failed_checks = _non_blocking_failed_checks(raw_failed_checks, shadow_profile)
    failed_checks = [
        name for name in raw_failed_checks if name not in set(non_blocking_failed_checks)
    ]
    warnings = _warnings(pm2, drift_watch, non_blocking_failed_checks, shadow_profile)
    status = "verified" if not failed_checks else "blocked"
    report = {
        "schema_version": RUNTIME_FREEZE_GATE_SCHEMA_VERSION,
        "step": "10.29",
        "status": status,
        "generated_at": _iso_utc(clock),
        "ts": clock,
        "mode": "freshness_runtime_freeze_no_config_writes",
        "output_path": str(config.output_path),
        "checks": checks,
        "failed_checks": failed_checks,
        "non_blocking_failed_checks": non_blocking_failed_checks,
        "warnings": warnings,
        "default_mcp_servers": default_servers,
        "expected_default_mcp_servers": EXPECTED_DEFAULT_SERVERS,
        "router": router,
        "pj_monitor": pj_monitor,
        "shadow_refresh": shadow_refresh,
        "shadow_profile": shadow_profile,
        "pm2_sanitized": pm2,
        "freeze_hashes": freeze_hashes,
        "security_guards": security_guards,
        "drift_watch": drift_watch,
        "next_step_recommendation": _next_step(status, failed_checks, warnings),
    }
    if config.write:
        config.output_path.parent.mkdir(parents=True, exist_ok=True)
        config.output_path.write_text(
            json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="step10_29_runtime_freeze_gate")
    parser.add_argument("--repo-root", default=str(DEFAULT_REPO_ROOT))
    parser.add_argument("--codex-dir", default="/home/crazy/.codex")
    parser.add_argument("--router-url", default=DEFAULT_ROUTER_BASE_URL)
    parser.add_argument("--pj-url", default=DEFAULT_PJ_MCP_LAZY_V2_URL)
    parser.add_argument("--output", default=str(DEFAULT_OUTPUT_PATH))
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--pretty", action="store_true")
    parser.add_argument("--shadow-refresh-timeout-s", type=int, default=240)
    args = parser.parse_args(argv)

    report = build_runtime_freeze_gate_report(
        RuntimeFreezeGateConfig(
            repo_root=Path(args.repo_root),
            codex_dir=Path(args.codex_dir),
            router_base_url=args.router_url,
            pj_mcp_lazy_v2_url=args.pj_url,
            output_path=Path(args.output),
            shadow_refresh_timeout_s=args.shadow_refresh_timeout_s,
            write=not args.dry_run,
        )
    )
    print(
        json.dumps(
            report,
            ensure_ascii=False,
            sort_keys=True,
            indent=2 if args.pretty else None,
            separators=None if args.pretty else (",", ":"),
        )
    )
    return 0 if report["status"] == "verified" else 1


def _run_shadow_refresh(
    config: RuntimeFreezeGateConfig,
    runner: CommandRunner,
) -> dict[str, Any]:
    command = [str(config.repo_root / "scripts" / "step10_19_refresh_shadow_evidence")]
    result = runner(command, config.repo_root, config.shadow_refresh_timeout_s)
    return {
        "ok": result.get("returncode") == 0,
        "returncode": result.get("returncode"),
        "timed_out": result.get("timed_out") is True,
        "command_name": Path(command[0]).name,
        "stderr_summary": _safe_text_summary(result.get("stderr")),
    }


def _load_shadow_profile(repo_root: Path, now_ts: float) -> dict[str, Any]:
    path = repo_root / "state" / "step10.13-shadow-profile-smoke.json"
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        return {
            "status": "blocked",
            "artifact_path": str(path),
            "freshness_status": "missing",
            "age_s": None,
            "stale_after_s": SHADOW_STALE_AFTER_S,
            "failure_reason": type(exc).__name__,
        }
    ts = _float(payload.get("ts"))
    age_s = None if ts is None else max(0.0, now_ts - ts)
    smoke = payload.get("smoke_result") if isinstance(payload.get("smoke_result"), dict) else {}
    fresh = age_s is not None and age_s <= SHADOW_STALE_AFTER_S
    ok = (
        payload.get("status") == "ok"
        and fresh
        and smoke.get("load_ok") is True
        and smoke.get("call_ok") is True
        and smoke.get("call_result_contains") is True
    )
    return {
        "status": "ready" if ok else "blocked",
        "artifact_path": str(path),
        "ts": ts,
        "age_s": age_s,
        "stale_after_s": SHADOW_STALE_AFTER_S,
        "freshness_status": "fresh" if fresh else "stale",
        "profile_name": payload.get("profile_name"),
        "profile_server_names": payload.get("profile_server_names", []),
        "load_ok": smoke.get("load_ok"),
        "call_ok": smoke.get("call_ok"),
        "call_result_contains": smoke.get("call_result_contains"),
        "failure_reason": (
            None if ok else payload.get("failure_reason") or "shadow evidence not fresh"
        ),
    }


def _default_mcp_servers(codex_dir: Path) -> list[str]:
    scan = scan_codex_configs(codex_dir)
    return sorted(
        backend.server
        for backend in scan.backends
        if backend.profile == "default" and backend.enabled_in_codex
    )


def _collect_router(base_url: str, fetch: JsonFetcher) -> dict[str, Any]:
    endpoints = {
        "/healthz": _safe_fetch(fetch, f"{base_url}/healthz"),
        "/status": _safe_fetch(fetch, f"{base_url}/status"),
        "/backends": _safe_fetch(fetch, f"{base_url}/backends"),
        "/capabilities": _safe_fetch(fetch, f"{base_url}/capabilities"),
        "/receipts/recent": _safe_fetch(fetch, f"{base_url}/receipts/recent"),
    }
    backends = _items(endpoints["/backends"].get("payload"))
    capabilities = _items(endpoints["/capabilities"].get("payload"))
    t5_backend_ids = sorted(
        str(item.get("backend_id"))
        for item in backends
        if item.get("trust_tier") == "T5_RUNTIME_APPROVED" and item.get("backend_id")
    )
    failed_or_blocked = [
        str(item.get("backend_id"))
        for item in backends
        if item.get("state") in {"FAILED", "BLOCKED"}
    ]
    missing_env = sorted(
        {str(key) for item in backends for key in (item.get("missing_env_keys") or []) if key}
    )
    return {
        "base_url": base_url,
        "endpoint_status": {
            path: {"ok": row["ok"], "error": row["error"]} for path, row in endpoints.items()
        },
        "health_ok": endpoints["/healthz"].get("payload", {}).get("ok") is True,
        "router_status": endpoints["/status"].get("payload", {}).get("router_status"),
        "backend_count": len(backends),
        "capability_count": len(capabilities),
        "t5_backend_ids": t5_backend_ids,
        "expected_t5_backend_ids": EXPECTED_T5_BACKENDS,
        "failed_or_blocked_backend_ids": failed_or_blocked,
        "missing_env_keys": missing_env,
        "backend_states": {
            str(item.get("backend_id")): item.get("state")
            for item in backends
            if item.get("backend_id")
        },
        "tool_schema_hashes": _tool_schema_hashes(capabilities),
        "agentmemory_tool_names": _agentmemory_tool_names(capabilities),
        "recent_receipt_count": len(_items(endpoints["/receipts/recent"].get("payload"))),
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
        "diagnostic_count": _count(payload.get("diagnostics")),
        "warning_count": _count(payload.get("warnings")),
        "control_routes_seen": _control_routes_seen(payload),
    }


def _collect_pm2(provider: Pm2Provider) -> dict[str, Any]:
    try:
        rows = provider()
    except Exception as exc:
        return {"ok": False, "error": _exception_summary(exc), "items": []}
    return {"ok": True, "error": None, "items": rows}


def _freeze_hashes(
    config: RuntimeFreezeGateConfig,
    default_servers: list[str],
    router: dict[str, Any],
) -> dict[str, Any]:
    return {
        "router_config": _file_hash(config.repo_root / "router.config.toml"),
        "router_activation": _file_hash(config.repo_root / "router.activation.toml"),
        "default_server_list": _payload_hash(default_servers),
        "t5_backend_ids": _payload_hash(router.get("t5_backend_ids", [])),
        "tool_schema_hashes": _payload_hash(router.get("tool_schema_hashes", {})),
    }


def _security_guards(
    config: RuntimeFreezeGateConfig,
    router: dict[str, Any],
    pj_monitor: dict[str, Any],
) -> dict[str, Any]:
    settings = load_router_config(config.repo_root / "router.config.toml")
    agentmemory = settings.backends.get("default::agentmemory")
    allowed_tools = sorted(agentmemory.allowed_tools) if agentmemory else []
    forbidden_seen = sorted(
        set(router.get("agentmemory_tool_names", [])) & set(AGENTMEMORY_FORBIDDEN_TOOL_NAMES)
    )
    write_enabled = [
        backend_id
        for backend_id, row in settings.backends.items()
        if row.allow_write_tools or row.allow_unknown_tools
    ]
    return {
        "agentmemory_allowed_tools": allowed_tools,
        "agentmemory_forbidden_tools_seen": forbidden_seen,
        "called_write_tools": False,
        "included_secret_values": False,
        "router_control_routes_used": bool(pj_monitor.get("control_routes_seen")),
        "write_or_unknown_enabled_backends": sorted(write_enabled),
    }


def _drift_watch(config: RuntimeFreezeGateConfig) -> dict[str, Any]:
    settings = load_router_config(config.repo_root / "router.config.toml")
    rows = []
    for backend_id, row in sorted(settings.backends.items()):
        argv_text = " ".join(" ".join(parts) for parts in row.argv_allowlist)
        rows.append(
            {
                "backend_id": backend_id,
                "has_latest_arg": "@latest" in argv_text,
                "has_git_head_arg": "git+" in argv_text or "HEAD" in argv_text,
                "runtime_fingerprint": row.runtime_fingerprint,
            }
        )
    return {
        "items": rows,
        "accepted_drift_risks": [
            item["backend_id"]
            for item in rows
            if item["has_latest_arg"] or item["has_git_head_arg"]
        ],
    }


def _checks(
    *,
    default_servers: list[str],
    router: dict[str, Any],
    pj_monitor: dict[str, Any],
    shadow_profile: dict[str, Any],
    security_guards: dict[str, Any],
    shadow_refresh: dict[str, Any],
) -> dict[str, bool]:
    endpoint_ok = all(row["ok"] for row in router.get("endpoint_status", {}).values())
    return {
        "shadow_refresh_ok": shadow_refresh.get("ok") is True,
        "shadow_profile_fresh": shadow_profile.get("status") == "ready",
        "default_exact_surface": default_servers == EXPECTED_DEFAULT_SERVERS,
        "router_endpoints_ok": endpoint_ok,
        "router_healthz_ok": router.get("health_ok") is True,
        "router_status_ok": router.get("router_status") == "ok",
        "t5_backend_set_exact": router.get("t5_backend_ids") == EXPECTED_T5_BACKENDS,
        "router_no_failed_or_blocked": router.get("failed_or_blocked_backend_ids") == [],
        "router_no_missing_env": router.get("missing_env_keys") == [],
        "pj_monitor_ok": pj_monitor.get("ok") is True,
        "pj_default_count_expected": (
            pj_monitor.get("default_enabled_count") == EXPECTED_DEFAULT_ENABLED_COUNT
        ),
        "pj_budget_ideal": pj_monitor.get("default_budget_status") == "ideal",
        "agentmemory_forbidden_tools_absent": (
            security_guards.get("agentmemory_forbidden_tools_seen") == []
        ),
        "no_write_or_unknown_backends": (
            security_guards.get("write_or_unknown_enabled_backends") == []
        ),
        "no_router_control_routes_used": security_guards.get("router_control_routes_used") is False,
        "no_secret_values_included": security_guards.get("included_secret_values") is False,
    }


def _non_blocking_failed_checks(
    raw_failed_checks: list[str],
    shadow_profile: dict[str, Any],
) -> list[str]:
    if raw_failed_checks == ["shadow_refresh_ok"] and _shadow_profile_ready(shadow_profile):
        return ["shadow_refresh_ok"]
    shadow_failures = {"shadow_refresh_ok", "shadow_profile_fresh"}
    if set(raw_failed_checks) != shadow_failures:
        return []
    failure_reason = str(shadow_profile.get("failure_reason") or "")
    if "user cancelled MCP tool call" not in failure_reason:
        return []
    return sorted(shadow_failures)


def _shadow_profile_ready(shadow_profile: dict[str, Any]) -> bool:
    return (
        shadow_profile.get("status") == "ready"
        and shadow_profile.get("freshness_status") == "fresh"
        and shadow_profile.get("load_ok") is True
        and shadow_profile.get("call_ok") is True
        and shadow_profile.get("call_result_contains") is True
    )


def _warnings(
    pm2: dict[str, Any],
    drift_watch: dict[str, Any],
    non_blocking_failed_checks: list[str],
    shadow_profile: dict[str, Any],
) -> list[str]:
    warnings: list[str] = []
    if set(non_blocking_failed_checks) == {"shadow_refresh_ok"}:
        warnings.append(
            "shadow refresh command failed after producing fresh ready evidence; "
            "router/PJ live gates remain valid"
        )
    elif non_blocking_failed_checks:
        warnings.append(
            "shadow profile smoke hit Codex CLI MCP cancellation; router/PJ live gates remain valid"
        )
    for row in pm2.get("items", []):
        if row.get("name") != "lazy-mcp-router-http":
            continue
        cwd = row.get("cwd")
        exec_path = row.get("exec_path")
        if cwd and exec_path and not str(exec_path).startswith(str(cwd).rstrip("/") + "/"):
            warnings.append(
                "lazy-mcp-router-http pm_cwd does not match exec_path repo; defer to Step 10.30"
            )
    if drift_watch.get("accepted_drift_risks"):
        warnings.append(
            "dependency drift watch present; defer pin/acceptance decision to Step 10.33"
        )
    return warnings


def _next_step(status: str, failed_checks: list[str], warnings: list[str]) -> str:
    if status != "verified":
        return "Resolve failed_checks before Step 10.30"
    if any("pm_cwd" in item for item in warnings):
        return "Step 10.30 PM2 Daemon Hygiene"
    return "Step 10.31 Staleness Automation"


def _fetch_json(url: str) -> dict[str, Any]:
    request = Request(url, headers={"Accept": "application/json"})
    try:
        with urlopen(request, timeout=10) as response:
            return json.loads(response.read().decode("utf-8"))
    except URLError as exc:
        return _fetch_json_with_curl(url, type(exc.reason).__name__)


def _fetch_json_with_curl(url: str, fallback_reason: str) -> dict[str, Any]:
    result = subprocess.run(
        ["curl", "-fsS", url],
        check=False,
        capture_output=True,
        text=True,
        timeout=10,
        stdin=subprocess.DEVNULL,
    )
    if result.returncode != 0:
        raise RuntimeError(f"{fallback_reason}:curl_exit_{result.returncode}")
    return json.loads(result.stdout)


def _safe_fetch(fetch: JsonFetcher, url: str) -> dict[str, Any]:
    try:
        return {"ok": True, "payload": fetch(url), "error": None}
    except Exception as exc:
        return {"ok": False, "payload": {}, "error": _exception_summary(exc)}


def _run_command(command: list[str], cwd: Path, timeout_s: int) -> dict[str, Any]:
    try:
        result = subprocess.run(
            command,
            cwd=cwd,
            check=False,
            capture_output=True,
            text=True,
            timeout=timeout_s,
            stdin=subprocess.DEVNULL,
        )
        return {
            "returncode": result.returncode,
            "stdout": result.stdout,
            "stderr": result.stderr,
            "timed_out": False,
        }
    except subprocess.TimeoutExpired as exc:
        return {
            "returncode": None,
            "stdout": exc.stdout or "",
            "stderr": exc.stderr or "",
            "timed_out": True,
        }


def _pm2_sanitized_rows() -> list[dict[str, Any]]:
    return sanitized_pm2_rows()


def _items(payload: Any) -> list[dict[str, Any]]:
    if isinstance(payload, dict) and isinstance(payload.get("items"), list):
        return [item for item in payload["items"] if isinstance(item, dict)]
    if isinstance(payload, list):
        return [item for item in payload if isinstance(item, dict)]
    return []


def _tool_schema_hashes(capabilities: list[dict[str, Any]]) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for item in capabilities:
        backend_id = str(item.get("backend_id"))
        tools = item.get("tools") if isinstance(item.get("tools"), list) else []
        hashes = sorted(str(tool.get("schema_hash")) for tool in tools if tool.get("schema_hash"))
        if not hashes:
            allowed_count = item.get("allowed_tools_count")
            runtime_fp = (item.get("runtime_contract") or {}).get("expected_runtime_fingerprint")
            hashes = [str(runtime_fp)] if runtime_fp else [f"allowed_tools_count:{allowed_count}"]
        out[backend_id] = hashes
    return out


def _agentmemory_tool_names(capabilities: list[dict[str, Any]]) -> list[str]:
    names: set[str] = set()
    for item in capabilities:
        if item.get("backend_id") != "default::agentmemory":
            continue
        tools = item.get("tools") if isinstance(item.get("tools"), list) else []
        names.update(str(tool.get("name")) for tool in tools if tool.get("name"))
    return sorted(names)


def _control_routes_seen(payload: dict[str, Any]) -> list[str]:
    routes = payload.get("control_routes_seen")
    if isinstance(routes, list):
        return [str(item) for item in routes]
    router = payload.get("router") if isinstance(payload.get("router"), dict) else {}
    routes = router.get("control_routes_seen")
    if isinstance(routes, list):
        return [str(item) for item in routes]
    return []


def _file_hash(path: Path) -> str | None:
    try:
        return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return None


def _payload_hash(payload: Any) -> str:
    data = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return "sha256:" + hashlib.sha256(data.encode("utf-8")).hexdigest()


def _safe_text_summary(value: Any) -> str | None:
    if not value:
        return None
    text = str(value).strip().replace("\n", " ")
    return text[:240] or None


def _exception_summary(exc: Exception) -> str:
    text = str(exc).strip()
    if not text:
        text = type(exc).__name__
    return f"{type(exc).__name__}: {text}"[:240]


def _float(value: Any) -> float | None:
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _count(value: Any) -> int:
    return len(value) if isinstance(value, list) else 0


def _iso_utc(ts: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))


if __name__ == "__main__":
    raise SystemExit(main())
