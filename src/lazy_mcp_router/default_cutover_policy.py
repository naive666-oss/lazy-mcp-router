from __future__ import annotations

import json
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any
from urllib.error import URLError
from urllib.request import Request, urlopen

from lazy_mcp_router.backend_compiler import (
    DIRECT_STDIO,
    MCP_REMOTE,
    T5_RUNTIME_APPROVED,
    EnvResolver,
    evaluate_backends,
)
from lazy_mcp_router.codex_config import CodexScanResult, DiscoveredBackend, scan_codex_configs
from lazy_mcp_router.router_config import RouterSettings, load_router_config

CUTOVER_POLICY_SCHEMA_VERSION = "lazy_mcp_router_default_cutover_policy.v1"
DEFAULT_CUTOVER_POLICY_PATH = Path("state/step10.21-default-cutover-policy.json")
DEFAULT_AGENTMEMORY_SMOKE_PATH = Path("state/step10.22-agentmemory-smoke.json")
DEFAULT_ROUTER_BASE_URL = "http://127.0.0.1:7791"
DEFAULT_ROUTER_TIMEOUT_S = 0.75


def build_cutover_policy_report(
    *,
    codex_dir: Path | None = None,
    config_path: Path | None = None,
    output_path: Path | None = None,
    env_resolver: EnvResolver | None = None,
    npx_available: bool | None = None,
    router_base_url: str = DEFAULT_ROUTER_BASE_URL,
    router_fetch_json: Callable[[str], dict[str, Any]] | None = None,
    agentmemory_smoke_path: Path | None = None,
    now: float | None = None,
    write: bool = False,
) -> dict[str, Any]:
    scan = scan_codex_configs(codex_dir)
    settings = load_router_config(config_path)
    evaluations = evaluate_backends(
        scan.backends,
        settings,
        env_resolver=env_resolver,
        npx_available=npx_available,
    )
    report = _report_from_scan(
        scan,
        settings,
        evaluations,
        live_router=_collect_live_router(router_base_url, router_fetch_json),
        agentmemory_smoke=_load_agentmemory_smoke(
            agentmemory_smoke_path or DEFAULT_AGENTMEMORY_SMOKE_PATH
        ),
        output_path=output_path or DEFAULT_CUTOVER_POLICY_PATH,
        now=time.time() if now is None else now,
    )
    if write:
        path = Path(report["output_path"])
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
    return report


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(prog="step10_21_default_cutover_policy")
    parser.add_argument("--codex-dir")
    parser.add_argument("--config")
    parser.add_argument("--output", default=str(DEFAULT_CUTOVER_POLICY_PATH))
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--no-npx-check", action="store_true")
    parser.add_argument("--router-url", default=DEFAULT_ROUTER_BASE_URL)
    parser.add_argument("--agentmemory-smoke", default=str(DEFAULT_AGENTMEMORY_SMOKE_PATH))
    parser.add_argument("--pretty", action="store_true")
    args = parser.parse_args(argv)

    report = build_cutover_policy_report(
        codex_dir=Path(args.codex_dir) if args.codex_dir else None,
        config_path=Path(args.config) if args.config else None,
        output_path=Path(args.output),
        npx_available=True if args.no_npx_check else None,
        router_base_url=args.router_url,
        agentmemory_smoke_path=Path(args.agentmemory_smoke),
        write=not args.dry_run,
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
    return 0 if report["ok"] else 1


def _report_from_scan(
    scan: CodexScanResult,
    settings: RouterSettings,
    evaluations,
    *,
    live_router: dict[str, Any],
    agentmemory_smoke: dict[str, Any],
    output_path: Path,
    now: float,
) -> dict[str, Any]:
    evals_by_id = {item.backend_id: item for item in evaluations}
    t5_by_server = _t5_by_server(evaluations)
    live_t5_by_server = _live_t5_by_server(live_router.get("backends", []))
    default_backends = [
        backend
        for backend in scan.backends
        if backend.profile == "default" and backend.enabled_in_codex
    ]

    move_to_router: list[dict[str, Any]] = []
    router_candidates: list[dict[str, Any]] = []
    keep_direct: list[dict[str, Any]] = []
    blocked: list[dict[str, Any]] = []
    default_servers: list[dict[str, Any]] = []

    for backend in default_backends:
        evaluation = evals_by_id.get(backend.backend_id)
        row = _safe_default_row(backend, evaluation)
        default_servers.append(row)
        direct_t5 = (
            evaluation if evaluation and evaluation.trust_tier == T5_RUNTIME_APPROVED else None
        )
        equivalent_t5 = _equivalent_t5(backend, t5_by_server)
        live_t5 = _equivalent_live_t5(backend, live_t5_by_server)
        smoke_t5 = _agentmemory_smoke_t5(backend, agentmemory_smoke)
        if direct_t5 or equivalent_t5 or live_t5 or smoke_t5:
            smoke_reason = smoke_t5.get("reason") if smoke_t5 else None
            target = direct_t5 or equivalent_t5 or live_t5
            move_to_router.append(
                {
                    **row,
                    "router_backend_id": _target_value(target, "backend_id")
                    if target
                    else backend.backend_id,
                    "router_profile": _target_value(target, "profile")
                    if target
                    else backend.profile,
                    "trust_tier": _target_value(target, "trust_tier")
                    if target
                    else T5_RUNTIME_APPROVED,
                    "runtime_state": _target_value(target, "state")
                    if target
                    else smoke_t5.get("status"),
                    "reason": smoke_reason
                    or (
                        "same backend is runtime approved"
                        if _target_value(target, "backend_id") == backend.backend_id
                        else "same server has runtime-approved router backend"
                    ),
                }
            )
            continue

        reason = _blocking_reason(backend, evaluation, settings)
        if reason:
            blocked.append({**row, "blocking_reason": reason})
            keep_direct.append({**row, "reason": f"blocked: {reason}"})
            continue

        router_candidates.append(
            {
                **row,
                "reason": _candidate_reason(backend, evaluation),
                "required_env_keys": list(row["env_keys"]),
            }
        )
        keep_direct.append({**row, "reason": "router parity not proven yet"})

    recommended = ["lazy-mcp-router"]
    recommended.extend(row["server"] for row in keep_direct if row["server"] not in recommended)
    ok = bool(default_backends)
    return {
        "schema_version": CUTOVER_POLICY_SCHEMA_VERSION,
        "ok": ok,
        "ts": now,
        "output_path": str(output_path),
        "source": {
            "default_profile": "config.toml",
            "router_config": "router.config.toml",
            "live_router_status": live_router["status"],
            "live_router_error": live_router["error"],
            "agentmemory_smoke_status": agentmemory_smoke["status"],
            "agentmemory_smoke_error": agentmemory_smoke["error"],
            "default_enabled_count": len(default_backends),
            "router_backend_count": len(settings.backends),
            "live_router_backend_count": len(live_router.get("backends", [])),
            "scan_diagnostic_count": len(scan.diagnostics),
        },
        "summary": {
            "default_enabled_count": len(default_backends),
            "move_to_router_count": len(move_to_router),
            "router_candidate_count": len(router_candidates),
            "keep_direct_count": len(keep_direct),
            "blocked_count": len(blocked),
            "recommended_default_count": len(recommended),
        },
        "default_servers": default_servers,
        "router_ready": move_to_router,
        "move_to_router": move_to_router,
        "router_candidates": router_candidates,
        "keep_direct": keep_direct,
        "blocked": blocked,
        "recommended_default_servers": recommended,
        "diagnostics": [_safe_diagnostic(item) for item in scan.diagnostics],
    }


def _load_agentmemory_smoke(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {"status": "unavailable", "error": "agentmemory smoke report not found"}
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        return {"status": "blocked", "error": type(exc).__name__}
    if not isinstance(payload, dict):
        return {"status": "blocked", "error": "agentmemory smoke report must be object"}
    if payload.get("schema_version") != "lazy_mcp_router_agentmemory_smoke.v1":
        return {"status": "blocked", "error": "unsupported agentmemory smoke schema"}
    return {
        "status": str(payload.get("status", "blocked")),
        "error": payload.get("failure_reason"),
        "ok": payload.get("ok") is True,
        "read_tool_count": int(payload.get("read_tool_count", 0) or 0),
        "read_tools": [str(item) for item in payload.get("read_tools", [])]
        if isinstance(payload.get("read_tools"), list)
        else [],
    }


def _agentmemory_smoke_t5(
    backend: DiscoveredBackend, smoke: dict[str, Any]
) -> dict[str, str] | None:
    if backend.backend_id != "default::agentmemory":
        return None
    if smoke.get("status") not in {"ready", "fallback_core"}:
        return None
    if int(smoke.get("read_tool_count", 0) or 0) <= 0:
        return None
    return {
        "status": str(smoke["status"]),
        "reason": f"agentmemory {smoke['status']} smoke passed",
    }


def _t5_by_server(evaluations) -> dict[str, list[Any]]:
    rows: dict[str, list[Any]] = {}
    for evaluation in evaluations:
        if evaluation.trust_tier == T5_RUNTIME_APPROVED:
            rows.setdefault(evaluation.server, []).append(evaluation)
    return rows


def _live_t5_by_server(backends: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    rows: dict[str, list[dict[str, Any]]] = {}
    for backend in backends:
        if backend.get("trust_tier") == T5_RUNTIME_APPROVED and backend.get("server"):
            rows.setdefault(str(backend["server"]), []).append(backend)
    return rows


def _equivalent_t5(backend: DiscoveredBackend, t5_by_server: dict[str, list[Any]]):
    for evaluation in t5_by_server.get(backend.server, []):
        if evaluation.backend_id != backend.backend_id:
            return evaluation
    return None


def _equivalent_live_t5(
    backend: DiscoveredBackend,
    t5_by_server: dict[str, list[dict[str, Any]]],
) -> dict[str, Any] | None:
    for row in t5_by_server.get(backend.server, []):
        if row.get("backend_id") != backend.backend_id:
            return row
    return None


def _target_value(target, key: str) -> str | None:
    value = target.get(key) if isinstance(target, dict) else getattr(target, key, None)
    return str(value) if value is not None else None


def _collect_live_router(
    base_url: str,
    fetch_json: Callable[[str], dict[str, Any]] | None,
) -> dict[str, Any]:
    try:
        payload = (
            fetch_json("/backends") if fetch_json else _fetch_router_json(base_url, "/backends")
        )
    except Exception as exc:
        return {"status": "unavailable", "error": type(exc).__name__, "backends": []}
    rows = payload.get("items") if isinstance(payload, dict) else []
    return {
        "status": "ok",
        "error": None,
        "backends": [row for row in rows if isinstance(row, dict)]
        if isinstance(rows, list)
        else [],
    }


def _fetch_router_json(base_url: str, path: str) -> dict[str, Any]:
    url = f"{base_url.rstrip('/')}{path}"
    request = Request(url, headers={"Accept": "application/json"})
    try:
        with urlopen(request, timeout=DEFAULT_ROUTER_TIMEOUT_S) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except URLError as exc:
        raise RuntimeError(type(exc.reason).__name__) from exc
    return payload if isinstance(payload, dict) else {}


def _safe_default_row(backend: DiscoveredBackend, evaluation) -> dict[str, Any]:
    return {
        "backend_id": backend.backend_id,
        "profile": backend.profile,
        "server": backend.server,
        "source_file": backend.source_file,
        "enabled_in_codex": backend.enabled_in_codex,
        "adapter": evaluation.adapter if evaluation else None,
        "transport": evaluation.transport if evaluation else None,
        "command_name": evaluation.command_name if evaluation else _command_name(backend.command),
        "url_scheme": evaluation.transport_summary["url_scheme"]
        if evaluation
        else _url_scheme(backend.url),
        "url_host": evaluation.transport_summary["url_host"]
        if evaluation
        else _url_host(backend.url),
        "env_keys": list(backend.env_keys),
        "router_config_present": bool(evaluation.router_config_present) if evaluation else False,
        "enabled_in_router_config": bool(evaluation.enabled_in_router_config)
        if evaluation
        else False,
        "trust_tier": evaluation.trust_tier if evaluation else None,
        "activation_level": evaluation.activation_level if evaluation else None,
    }


def _blocking_reason(
    backend: DiscoveredBackend, evaluation, settings: RouterSettings
) -> str | None:
    if (
        evaluation
        and evaluation.adapter == MCP_REMOTE
        and evaluation.transport_summary["url_scheme"] == "http"
    ):
        return "private_http_remote_not_approved"
    if evaluation and "runtime_remote_https_required" in evaluation.diagnostics:
        return "private_http_remote_not_approved"
    if evaluation and evaluation.adapter == MCP_REMOTE:
        host = evaluation.transport_summary["url_host"]
        if host and host not in {item.lower() for item in settings.allowed_remote_hosts}:
            return "remote_host_not_allowlisted"
    if backend.url and _url_scheme(backend.url) == "http":
        return "private_http_remote_not_approved"
    return None


def _candidate_reason(backend: DiscoveredBackend, evaluation) -> str:
    if evaluation and evaluation.adapter == DIRECT_STDIO:
        if backend.env_keys:
            return "direct stdio backend needs router env allowlist and smoke"
        return "direct stdio backend needs router config and smoke"
    if evaluation and evaluation.adapter == MCP_REMOTE:
        return "remote MCP backend needs router allowlist and smoke"
    return "backend needs router config and smoke"


def _safe_diagnostic(item) -> dict[str, str]:
    return {
        "severity": str(item.severity),
        "code": str(item.code),
        "message": str(item.message),
        "source_file": str(item.source_file),
    }


def _command_name(command: list[str]) -> str | None:
    if not command:
        return None
    return Path(str(command[0])).name


def _url_scheme(url: str | None) -> str | None:
    if not url:
        return None
    return url.split(":", 1)[0].lower() if ":" in url else None


def _url_host(url: str | None) -> str | None:
    if not url or "//" not in url:
        return None
    return url.split("//", 1)[1].split("/", 1)[0].split(":", 1)[0].lower()


if __name__ == "__main__":
    raise SystemExit(main())
