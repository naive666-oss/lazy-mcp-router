from __future__ import annotations

import argparse
import json
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from lazy_mcp_router.mcp_change_doctor import (
    MCP_CHANGE_DOCTOR_SCHEMA_VERSION,
    _exception_summary,
    _safe_fetch,
)
from lazy_mcp_router.router_config import load_router_config
from lazy_mcp_router.runtime_freeze_gate import (
    DEFAULT_REPO_ROOT,
    DEFAULT_ROUTER_BASE_URL,
    _fetch_json,
)

MCP_CAPABILITY_CATALOG_SCHEMA_VERSION = "step10.37.mcp_capability_catalog.v1"
DEFAULT_OUTPUT_PATH = DEFAULT_REPO_ROOT / "state" / "step10.37-mcp-capability-catalog.json"
DEFAULT_DOCTOR_PATH = DEFAULT_REPO_ROOT / "state" / "step10.36-mcp-change-doctor.json"
REQUIRED_ENDPOINTS = ("/capabilities", "/backends")
READ_RISK_VALUES = {"read", "readonly", "read-only", "safe"}
SECRET_FRAGMENTS = ("SECRET_VALUE", "SHOULD_NOT_LEAK", "sk-", "ghp_", "xoxb-")

JsonFetcher = Callable[[str], dict[str, Any]]


def build_mcp_capability_catalog_report(
    *,
    repo_root: Path = DEFAULT_REPO_ROOT,
    router_base_url: str = DEFAULT_ROUTER_BASE_URL,
    output_path: Path = DEFAULT_OUTPUT_PATH,
    doctor_path: Path | None = None,
    write: bool = True,
    fetch_json: JsonFetcher | None = None,
    now: float | None = None,
) -> dict[str, Any]:
    clock = time.time() if now is None else now
    fetch = fetch_json or _fetch_json
    endpoints = _collect_router(router_base_url, fetch)
    settings = load_router_config(repo_root / "router.config.toml")
    doctor = _load_doctor(doctor_path or repo_root / "state" / DEFAULT_DOCTOR_PATH.name)
    backends = _safe_backends(endpoints["/backends"].get("payload"))
    capabilities_raw = _items(endpoints["/capabilities"].get("payload"))
    receipts = _safe_receipts(_items(endpoints["/receipts/recent"].get("payload")), endpoints)
    backend_index = {row["backend_id"]: row for row in backends if row["backend_id"]}
    receipts_by_backend = _latest_receipts_by_backend(receipts)
    capabilities, orphans = _capabilities(
        capabilities_raw,
        backend_index,
        receipts_by_backend,
        settings.backends,
    )
    checks = {
        "router_capabilities_readable": endpoints["/capabilities"]["ok"] is True,
        "router_backends_readable": endpoints["/backends"]["ok"] is True,
        "capability_orphans_labeled": all(row.get("orphan") is True for row in orphans),
        "doctor_has_no_failed_checks": doctor.get("failed_checks") == [],
        "artifact_secret_clean": True,
    }
    failed_checks = [name for name, ok in checks.items() if ok is not True]
    warnings = _warnings(endpoints, orphans, doctor)
    status = "blocked" if failed_checks else "warn" if warnings else "verified"
    report = {
        "schema_version": MCP_CAPABILITY_CATALOG_SCHEMA_VERSION,
        "step": "10.37",
        "status": status,
        "generated_at": _iso_utc(clock),
        "ts": clock,
        "mode": "read_only_mcp_capability_catalog",
        "output_path": str(output_path),
        "checks": checks,
        "failed_checks": failed_checks,
        "warnings": warnings,
        "router": {
            "base_url": router_base_url,
            "status": _router_status(endpoints),
            "endpoint_status": {
                path: {"ok": row["ok"], "error": row["error"]} for path, row in endpoints.items()
            },
            "receipt_store": _receipt_store(endpoints),
        },
        "doctor": doctor,
        "backends": backends,
        "capabilities": capabilities,
        "orphan_capabilities": orphans,
        "receipts_recent": receipts,
        "summary": {
            "backend_count": len(backends),
            "capability_count": len(capabilities),
            "orphan_capability_count": len(orphans),
            "receipt_count": len(receipts),
            "receipt_store": _receipt_store(endpoints),
        },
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


def main(argv: list[str] | None = None, *, fetch_json: JsonFetcher | None = None) -> int:
    parser = argparse.ArgumentParser(prog="mcp_capability_catalog")
    parser.add_argument("--repo-root", default=str(DEFAULT_REPO_ROOT))
    parser.add_argument("--router-url", default=DEFAULT_ROUTER_BASE_URL)
    parser.add_argument("--output")
    parser.add_argument("--doctor")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--pretty", action="store_true")
    args = parser.parse_args(argv)
    repo_root = Path(args.repo_root)
    output_path = (
        Path(args.output) if args.output else repo_root / "state" / DEFAULT_OUTPUT_PATH.name
    )
    try:
        report = build_mcp_capability_catalog_report(
            repo_root=repo_root,
            router_base_url=args.router_url,
            output_path=output_path,
            doctor_path=Path(args.doctor) if args.doctor else None,
            write=not args.dry_run,
            fetch_json=fetch_json,
        )
    except Exception as exc:
        print(json.dumps({"status": "error", "error": _exception_summary(exc)}, sort_keys=True))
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


def _collect_router(base_url: str, fetch: JsonFetcher) -> dict[str, dict[str, Any]]:
    return {
        path: _safe_endpoint_fetch(fetch, f"{base_url}{path}")
        for path in ("/healthz", "/status", "/backends", "/capabilities", "/receipts/recent")
    }


def _safe_endpoint_fetch(fetch: JsonFetcher, url: str) -> dict[str, Any]:
    row = _safe_fetch(fetch, url)
    row["error"] = _redact_secret_fragments(row.get("error"))
    return row


def _load_doctor(path: Path) -> dict[str, Any]:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        return {"status": "unavailable", "failed_checks": [], "error": _exception_summary(exc)}
    if (
        not isinstance(payload, dict)
        or payload.get("schema_version") != MCP_CHANGE_DOCTOR_SCHEMA_VERSION
    ):
        return {
            "status": "blocked",
            "failed_checks": ["doctor_schema"],
            "error": "unsupported schema",
        }
    return {
        "status": str(payload.get("status") or "unknown"),
        "failed_checks": _safe_string_list(payload.get("failed_checks")),
        "warnings": _safe_string_list(payload.get("warnings")),
        "next_recommendation": str(payload.get("next_recommendation") or "unknown"),
    }


def _safe_backends(payload: Any) -> list[dict[str, Any]]:
    rows = []
    for item in _items(payload):
        rows.append(
            {
                "backend_id": str(item.get("backend_id") or ""),
                "profile": str(item.get("profile") or ""),
                "server": str(item.get("server") or ""),
                "state": str(item.get("state") or "unknown"),
                "trust_tier": str(item.get("trust_tier") or "unknown"),
                "startup_ms": _number_or_none(item.get("startup_ms")),
                "call_count": _safe_int(item.get("call_count")),
                "evidence": ["endpoint:/backends"],
            }
        )
    return rows


def _safe_receipts(
    rows: list[dict[str, Any]],
    endpoints: dict[str, dict[str, Any]],
) -> list[dict[str, Any]]:
    source = _receipt_store(endpoints)
    out = []
    for item in rows[:50]:
        out.append(
            {
                "receipt_id": str(item.get("receipt_id") or ""),
                "backend_id": str(item.get("backend_id") or ""),
                "tool_id": str(item.get("tool_id") or ""),
                "status": str(item.get("status") or "unknown"),
                "latency_ms": _number_or_none(item.get("latency_ms")),
                "ts": item.get("ts") if _is_number(item.get("ts")) else None,
                "source": source if source in {"memory", "disk", "mixed"} else "none",
            }
        )
    return out


def _capabilities(
    rows: list[dict[str, Any]],
    backend_index: dict[str, dict[str, Any]],
    receipts_by_backend: dict[str, dict[str, Any]],
    config_backends,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    capabilities = []
    orphans = []
    for item in rows:
        backend_id = str(item.get("backend_id") or "")
        backend = backend_index.get(backend_id)
        config = config_backends.get(backend_id)
        tool_names = _tool_names(item, config)
        if not tool_names:
            tool_names = [str(item.get("name") or backend_id or "unknown")]
        for tool_name in tool_names:
            receipt = receipts_by_backend.get(backend_id, {})
            risk = _risk_for(tool_name, config)
            row = {
                "id": f"{backend_id}::{tool_name}",
                "name": tool_name,
                "kind": "tool",
                "backend_id": backend_id,
                "profile": str(item.get("profile") or (backend or {}).get("profile") or ""),
                "server": str(item.get("server") or (backend or {}).get("server") or ""),
                "risk": risk,
                "trust_tier": str(
                    item.get("trust_tier") or (backend or {}).get("trust_tier") or "unknown"
                ),
                "state": str((backend or {}).get("state") or _runtime_state(item)),
                "lazy": True,
                "status": "available" if backend else "unknown",
                "last_receipt_id": receipt.get("receipt_id"),
                "latency_ms": receipt.get("latency_ms"),
                "receipt_source": receipt.get("source", "none"),
                "env_keys": sorted(config.env_allowlist) if config else _env_keys(item),
                "orphan": backend is None,
                "evidence": ["endpoint:/capabilities"]
                + (["endpoint:/backends"] if backend else ["orphan:backend_not_found"])
                + ([f"receipt:{receipt['receipt_id']}"] if receipt.get("receipt_id") else []),
            }
            capabilities.append(row)
            if row["orphan"]:
                orphans.append({"backend_id": backend_id, "name": tool_name, "orphan": True})
    return capabilities, orphans


def _tool_names(item: dict[str, Any], config) -> list[str]:
    tools = item.get("tools") if isinstance(item.get("tools"), list) else None
    if tools:
        return sorted(
            str(tool.get("name")) for tool in tools if isinstance(tool, dict) and tool.get("name")
        )
    declared = item.get("declared_tools") if isinstance(item.get("declared_tools"), list) else None
    if declared:
        return sorted(
            str(tool.get("name"))
            for tool in declared
            if isinstance(tool, dict) and tool.get("name")
        )
    if config and config.allowed_tools:
        return sorted(config.allowed_tools)
    name = item.get("name")
    return [str(name)] if name else []


def _risk_for(tool_name: str, config) -> str:
    if not config:
        return "unknown"
    risk = str(config.tool_risks.get(tool_name) or "unknown").lower()
    if risk in READ_RISK_VALUES:
        return "read"
    return risk


def _env_keys(item: dict[str, Any]) -> list[str]:
    env_contract = item.get("env_contract") if isinstance(item.get("env_contract"), dict) else {}
    return _safe_string_list(env_contract.get("env_keys"))


def _runtime_state(item: dict[str, Any]) -> str:
    runtime = item.get("runtime_overlay") if isinstance(item.get("runtime_overlay"), dict) else {}
    return str(runtime.get("state") or "unknown")


def _latest_receipts_by_backend(receipts: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    out = {}
    for receipt in receipts:
        backend_id = receipt.get("backend_id")
        if backend_id:
            out[str(backend_id)] = receipt
    return out


def _warnings(
    endpoints: dict[str, dict[str, Any]],
    orphans: list[dict[str, Any]],
    doctor: dict[str, Any],
) -> list[str]:
    warnings = []
    if _receipt_store(endpoints) != "disk":
        warnings.append("receipt_disk_logging_enabled")
    if orphans:
        warnings.append("orphan_capabilities_present")
    if doctor.get("status") == "unavailable":
        warnings.append("doctor_not_verified")
    return warnings


def _router_status(endpoints: dict[str, dict[str, Any]]) -> str:
    if not all(endpoints[path]["ok"] for path in REQUIRED_ENDPOINTS):
        return "fail"
    payload = endpoints["/status"].get("payload", {})
    if isinstance(payload, dict) and payload.get("router_status") == "ok":
        return "ok"
    return "degraded"


def _receipt_store(endpoints: dict[str, dict[str, Any]]) -> str:
    status = endpoints.get("/status", {}).get("payload", {})
    if not isinstance(status, dict):
        return "none"
    memory_count = _safe_int(status.get("receipt_memory_count"))
    disk_count = _safe_int(status.get("receipt_disk_count"))
    log_enabled = status.get("receipt_log_enabled") is True
    if log_enabled and disk_count and memory_count:
        return "mixed"
    if log_enabled and disk_count:
        return "disk"
    if memory_count or status.get("receipt_count"):
        return "memory"
    return "none"


def _items(payload: Any) -> list[dict[str, Any]]:
    if isinstance(payload, dict) and isinstance(payload.get("items"), list):
        return [item for item in payload["items"] if isinstance(item, dict)]
    if isinstance(payload, list):
        return [item for item in payload if isinstance(item, dict)]
    return []


def _safe_string_list(value: Any) -> list[str]:
    if not isinstance(value, list):
        return []
    return sorted(str(item) for item in value if item)


def _safe_int(value: Any) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def _is_number(value: Any) -> bool:
    return isinstance(value, int | float) and not isinstance(value, bool)


def _number_or_none(value: Any) -> int | float | None:
    return value if _is_number(value) else None


def _artifact_secret_clean(report: dict[str, Any]) -> bool:
    text = json.dumps(report, ensure_ascii=False, sort_keys=True)
    return not any(fragment in text for fragment in SECRET_FRAGMENTS)


def _redact_secret_fragments(value: Any) -> str | None:
    if value in (None, ""):
        return None
    text = str(value)
    for fragment in SECRET_FRAGMENTS:
        text = text.replace(fragment, "[redacted]")
    return text


def _iso_utc(ts: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))


if __name__ == "__main__":
    raise SystemExit(main())
