from __future__ import annotations

import argparse
import json
import time
from collections import Counter
from collections.abc import Callable
from pathlib import Path
from typing import Any

from lazy_mcp_router.mcp_change_doctor import (
    MCP_CHANGE_DOCTOR_SCHEMA_VERSION,
    _exception_summary,
    _safe_fetch,
)
from lazy_mcp_router.router_config import RouterSettings, load_router_config
from lazy_mcp_router.runtime_freeze_gate import (
    DEFAULT_REPO_ROOT,
    DEFAULT_ROUTER_BASE_URL,
    _fetch_json,
)

MCP_CAPABILITY_CATALOG_V1_SCHEMA_VERSION = "step10.49.mcp_capability_catalog_v1.v1"
DEFAULT_OUTPUT_PATH = DEFAULT_REPO_ROOT / "state" / "step10.49-mcp-capability-catalog-v1.json"
DEFAULT_DOCTOR_PATH = DEFAULT_REPO_ROOT / "state" / "step10.36-mcp-change-doctor.json"
DEFAULT_RECEIPT_PATH = DEFAULT_REPO_ROOT / "state" / "receipts" / "router-receipts.jsonl"
REQUIRED_ENDPOINTS = ("/capabilities", "/backends")
READ_RISK_VALUES = {"read", "readonly", "read-only", "safe"}
SECRET_FRAGMENTS = ("SECRET_VALUE", "SHOULD_NOT_LEAK", "sk-", "ghp_", "xoxb-")

JsonFetcher = Callable[[str], dict[str, Any]]


def build_mcp_capability_catalog_v1_report(
    *,
    repo_root: Path = DEFAULT_REPO_ROOT,
    router_base_url: str = DEFAULT_ROUTER_BASE_URL,
    output_path: Path = DEFAULT_OUTPUT_PATH,
    receipt_path: Path = DEFAULT_RECEIPT_PATH,
    doctor_path: Path | None = None,
    query: str | None = None,
    backend_id: str | None = None,
    risk: str | None = None,
    state: str | None = None,
    write: bool = True,
    fetch_json: JsonFetcher | None = None,
    now: float | None = None,
) -> dict[str, Any]:
    clock = time.time() if now is None else now
    fetch = fetch_json or _fetch_json
    endpoints = _collect_router(router_base_url, fetch)
    settings = load_router_config(repo_root / "router.config.toml")
    doctor = _load_doctor(doctor_path or repo_root / "state" / DEFAULT_DOCTOR_PATH.name)
    backends = _safe_backends(_items(endpoints["/backends"].get("payload")))
    backend_index = {row["backend_id"]: row for row in backends if row["backend_id"]}
    capability_rows = _items(endpoints["/capabilities"].get("payload"))
    tools = _items(endpoints["/tools"].get("payload"))
    if not tools:
        tools = _fallback_tools(capability_rows, settings)
    disk_receipts, disk_warnings = _read_jsonl(receipt_path)
    router_receipts = _items(endpoints["/receipts/recent"].get("payload"))
    receipts = _dedupe_receipts(
        [(row, "disk") for row in disk_receipts] + [(row, "memory") for row in router_receipts]
    )
    receipt_source = _receipt_source(disk_receipts, router_receipts)
    items, orphans = _catalog_items(
        tools=tools,
        capability_rows=capability_rows,
        backend_index=backend_index,
        receipts=receipts,
        settings=settings,
        receipt_source=receipt_source,
    )
    filtered = _filter_items(items, query=query, backend_id=backend_id, risk=risk, state=state)
    checks = {
        "router_capabilities_readable": endpoints["/capabilities"]["ok"] is True,
        "router_backends_readable": endpoints["/backends"]["ok"] is True,
        "capability_orphans_labeled": all(row.get("orphan") is True for row in orphans),
        "artifact_secret_clean": True,
    }
    failed_checks = [name for name, ok in checks.items() if ok is not True]
    warnings = _warnings(endpoints, orphans, disk_warnings, receipt_source, doctor)
    report = {
        "schema_version": MCP_CAPABILITY_CATALOG_V1_SCHEMA_VERSION,
        "step": "10.49",
        "status": "blocked" if failed_checks else "warn" if warnings else "verified",
        "generated_at": _iso_utc(clock),
        "ts": clock,
        "mode": "read_only_mcp_capability_catalog_v1",
        "output_path": str(output_path),
        "filters": {
            "query": query,
            "backend_id": backend_id,
            "risk": risk,
            "state": state,
        },
        "checks": checks,
        "failed_checks": failed_checks,
        "warnings": warnings,
        "router": {
            "base_url": router_base_url,
            "status": _router_status(endpoints),
            "endpoint_status": {
                path: {"ok": row["ok"], "error": _redact_secret_fragments(row.get("error"))}
                for path, row in endpoints.items()
            },
            "receipt_source": receipt_source,
            "receipt_disk_count": len(disk_receipts),
            "receipt_memory_count": len(router_receipts),
        },
        "doctor": doctor,
        "summary": _summary(items, filtered, backends, receipts, receipt_source),
        "backends": backends,
        "items": filtered,
        "tools": filtered,
        "orphan_capabilities": orphans,
        "receipts_recent": [_safe_receipt(row) for row in receipts[-50:]],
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
    parser = argparse.ArgumentParser(prog="step10_49_capability_catalog_v1")
    parser.add_argument("--repo-root", default=str(DEFAULT_REPO_ROOT))
    parser.add_argument("--router-url", default=DEFAULT_ROUTER_BASE_URL)
    parser.add_argument("--receipt-path")
    parser.add_argument("--output")
    parser.add_argument("--doctor")
    parser.add_argument("--query")
    parser.add_argument("--backend-id")
    parser.add_argument("--risk")
    parser.add_argument("--state")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--pretty", action="store_true")
    args = parser.parse_args(argv)
    repo_root = Path(args.repo_root)
    output_path = (
        Path(args.output) if args.output else repo_root / "state" / DEFAULT_OUTPUT_PATH.name
    )
    receipt_path = (
        Path(args.receipt_path)
        if args.receipt_path
        else repo_root / "state" / "receipts" / "router-receipts.jsonl"
    )
    try:
        report = build_mcp_capability_catalog_v1_report(
            repo_root=repo_root,
            router_base_url=args.router_url,
            output_path=output_path,
            receipt_path=receipt_path,
            doctor_path=Path(args.doctor) if args.doctor else None,
            query=args.query,
            backend_id=args.backend_id,
            risk=args.risk,
            state=args.state,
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
        for path in (
            "/healthz",
            "/status",
            "/backends",
            "/capabilities",
            "/tools",
            "/receipts/recent",
        )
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


def _safe_backends(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out = []
    for item in rows:
        out.append(
            {
                "backend_id": str(item.get("backend_id") or ""),
                "profile": str(item.get("profile") or ""),
                "server": str(item.get("server") or ""),
                "state": str(item.get("state") or "unknown"),
                "trust_tier": str(item.get("trust_tier") or "unknown"),
                "startup_ms": _number_or_none(item.get("startup_ms")),
                "call_count": _safe_int(item.get("call_count")),
                "failure_count": _safe_int(item.get("failure_count")),
                "env_keys": _safe_string_list(item.get("env_keys")),
                "missing_env_keys": _safe_string_list(item.get("missing_env_keys")),
                "evidence": ["endpoint:/backends"],
            }
        )
    return out


def _fallback_tools(rows: list[dict[str, Any]], settings: RouterSettings) -> list[dict[str, Any]]:
    out = []
    for item in rows:
        backend_id = str(item.get("backend_id") or "")
        config = settings.backends.get(backend_id)
        names = _tool_names_from_capability(item)
        if not names and config:
            names = sorted(config.allowed_tools)
        for name in names:
            out.append(
                {
                    "tool_id": f"{backend_id}::{name}@declared",
                    "display": f"{item.get('server') or backend_id}.{name}",
                    "backend_id": backend_id,
                    "profile": str(item.get("profile") or ""),
                    "server": str(item.get("server") or ""),
                    "name": name,
                    "description": "Router allowlisted tool",
                    "state": _runtime_state(item),
                    "schema_cached": False,
                    "risk": _risk_for(name, config),
                    "requires_auth": bool(_env_keys(item)),
                    "source": "capability_fallback",
                    "last_seen": None,
                }
            )
    return out


def _catalog_items(
    *,
    tools: list[dict[str, Any]],
    capability_rows: list[dict[str, Any]],
    backend_index: dict[str, dict[str, Any]],
    receipts: list[dict[str, Any]],
    settings: RouterSettings,
    receipt_source: str,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    capability_index = {str(row.get("backend_id") or ""): row for row in capability_rows}
    receipts_by_tool = _latest_receipts_by_tool(receipts)
    receipts_by_backend = _latest_receipts_by_backend(receipts)
    items = []
    orphans = []
    seen_orphans = set()
    for tool in tools:
        backend_id = str(tool.get("backend_id") or "")
        name = str(tool.get("name") or "")
        backend = backend_index.get(backend_id)
        capability = capability_index.get(backend_id, {})
        config = settings.backends.get(backend_id)
        receipt = receipts_by_tool.get(str(tool.get("tool_id") or "")) or receipts_by_backend.get(
            backend_id,
            {},
        )
        orphan = backend is None
        if orphan and backend_id not in seen_orphans:
            orphans.append({"backend_id": backend_id, "name": name, "orphan": True})
            seen_orphans.add(backend_id)
        risk = str(tool.get("risk") or _risk_for(name, config)).lower()
        if risk in READ_RISK_VALUES:
            risk = "read"
        row = {
            "tool_id": str(tool.get("tool_id") or f"{backend_id}::{name}@unknown"),
            "name": name,
            "display": str(tool.get("display") or name),
            "backend_id": backend_id,
            "profile": str(tool.get("profile") or (backend or {}).get("profile") or ""),
            "server": str(tool.get("server") or (backend or {}).get("server") or ""),
            "risk": risk or "unknown",
            "trust_tier": str(
                (backend or {}).get("trust_tier") or capability.get("trust_tier") or "unknown"
            ),
            "state": str(tool.get("state") or (backend or {}).get("state") or "unknown"),
            "source": str(tool.get("source") or "unknown"),
            "requires_auth": tool.get("requires_auth") is True,
            "schema_cached": tool.get("schema_cached") is True,
            "last_seen": tool.get("last_seen") if _is_number(tool.get("last_seen")) else None,
            "latency_ms": _number_or_none(receipt.get("latency_ms")),
            "last_receipt_id": receipt.get("receipt_id"),
            "last_receipt_kind": receipt.get("kind"),
            "last_receipt_status": receipt.get("status"),
            "last_receipt_at": receipt.get("ts") if _is_number(receipt.get("ts")) else None,
            "receipt_source": receipt.get("_receipt_source") or receipt_source,
            "env_keys": sorted(config.env_allowlist) if config else _env_keys(capability),
            "orphan": orphan,
            "evidence": _evidence(tool, backend, capability, receipt),
        }
        items.append(row)
    return sorted(items, key=lambda row: (row["backend_id"], row["name"])), orphans


def _filter_items(
    items: list[dict[str, Any]],
    *,
    query: str | None,
    backend_id: str | None,
    risk: str | None,
    state: str | None,
) -> list[dict[str, Any]]:
    query_text = (query or "").strip().lower()
    out = []
    for item in items:
        if backend_id and item.get("backend_id") != backend_id:
            continue
        if risk and str(item.get("risk") or "").lower() != risk.lower():
            continue
        if state and str(item.get("state") or "").lower() != state.lower():
            continue
        if query_text:
            haystack = " ".join(
                str(item.get(key) or "")
                for key in ("tool_id", "name", "display", "backend_id", "profile", "server")
            ).lower()
            if query_text not in haystack:
                continue
        out.append(item)
    return out


def _read_jsonl(path: Path) -> tuple[list[dict[str, Any]], list[str]]:
    if not path.exists():
        return [], ["receipt_file_missing"]
    rows = []
    warnings = []
    for line_no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        try:
            payload = json.loads(line)
        except json.JSONDecodeError:
            warnings.append(f"corrupt_receipt_jsonl_line:{line_no}")
            continue
        if isinstance(payload, dict):
            rows.append(payload)
    return rows, warnings


def _dedupe_receipts(rows: list[tuple[dict[str, Any], str]]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    index: dict[str, dict[str, Any]] = {}
    for row, source in rows:
        safe = _safe_receipt(row)
        receipt_id = safe.get("receipt_id") or json.dumps(safe, sort_keys=True)
        existing = index.get(str(receipt_id))
        if existing:
            existing["_receipt_source"] = "mixed"
            continue
        safe["_receipt_source"] = source
        index[str(receipt_id)] = safe
        out.append(safe)
    return sorted(out, key=lambda row: _number_or_zero(row.get("ts")))


def _safe_receipt(item: dict[str, Any]) -> dict[str, Any]:
    return {
        "receipt_id": str(item.get("receipt_id") or ""),
        "kind": str(item.get("kind") or ""),
        "backend_id": str(item.get("backend_id") or ""),
        "tool_id": str(item.get("tool_id") or ""),
        "status": str(item.get("status") or "unknown"),
        "latency_ms": _number_or_none(item.get("latency_ms")),
        "failure_reason": _safe_string(item.get("failure_reason")),
        "redaction_status": str(item.get("redaction_status") or "unknown"),
        "ts": item.get("ts") if _is_number(item.get("ts")) else None,
        "_receipt_source": str(item.get("_receipt_source") or "unknown"),
    }


def _latest_receipts_by_tool(receipts: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    out = {}
    for receipt in receipts:
        tool_id = str(receipt.get("tool_id") or "")
        if tool_id:
            out[tool_id] = receipt
    return out


def _latest_receipts_by_backend(receipts: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    out = {}
    for receipt in receipts:
        backend_id = str(receipt.get("backend_id") or "")
        if backend_id:
            out[backend_id] = receipt
    return out


def _summary(
    items: list[dict[str, Any]],
    filtered: list[dict[str, Any]],
    backends: list[dict[str, Any]],
    receipts: list[dict[str, Any]],
    receipt_source: str,
) -> dict[str, Any]:
    return {
        "backend_count": len(backends),
        "tool_count": len(items),
        "filtered_tool_count": len(filtered),
        "receipt_count": len(receipts),
        "receipt_source": receipt_source,
        "risk_counts": dict(Counter(str(item.get("risk") or "unknown") for item in items)),
        "state_counts": dict(Counter(str(item.get("state") or "unknown") for item in items)),
        "trust_tier_counts": dict(
            Counter(str(item.get("trust_tier") or "unknown") for item in items)
        ),
        "backend_state_counts": dict(
            Counter(str(item.get("state") or "unknown") for item in backends)
        ),
        "failed_receipt_count": sum(
            1
            for item in receipts
            if str(item.get("status") or "").lower() in {"error", "fail", "failed"}
        ),
        "last_receipt_at": max(
            (_number_or_zero(item.get("ts")) for item in receipts),
            default=None,
        ),
    }


def _warnings(
    endpoints: dict[str, dict[str, Any]],
    orphans: list[dict[str, Any]],
    disk_warnings: list[str],
    receipt_source: str,
    doctor: dict[str, Any],
) -> list[str]:
    warnings = list(disk_warnings)
    if endpoints["/tools"]["ok"] is not True:
        warnings.append("router_tools_unavailable_used_capability_fallback")
    if endpoints["/receipts/recent"]["ok"] is not True:
        warnings.append("router_receipts_unavailable")
    if receipt_source == "none":
        warnings.append("receipt_source_none")
    if orphans:
        warnings.append("orphan_capabilities_present")
    if doctor.get("failed_checks"):
        warnings.append("doctor_failed_checks_present")
    return sorted(set(warnings))


def _router_status(endpoints: dict[str, dict[str, Any]]) -> str:
    if not all(endpoints[path]["ok"] for path in REQUIRED_ENDPOINTS):
        return "fail"
    payload = endpoints["/status"].get("payload", {})
    if isinstance(payload, dict) and payload.get("router_status") == "ok":
        return "ok"
    return "degraded"


def _receipt_source(
    disk_receipts: list[dict[str, Any]],
    router_receipts: list[dict[str, Any]],
) -> str:
    if disk_receipts and router_receipts:
        return "mixed"
    if disk_receipts:
        return "disk"
    if router_receipts:
        return "memory"
    return "none"


def _items(payload: Any) -> list[dict[str, Any]]:
    if isinstance(payload, dict) and isinstance(payload.get("items"), list):
        return [item for item in payload["items"] if isinstance(item, dict)]
    if isinstance(payload, list):
        return [item for item in payload if isinstance(item, dict)]
    return []


def _tool_names_from_capability(item: dict[str, Any]) -> list[str]:
    for key in ("tools", "declared_tools"):
        rows = item.get(key) if isinstance(item.get(key), list) else None
        if rows:
            return sorted(
                str(tool.get("name"))
                for tool in rows
                if isinstance(tool, dict) and tool.get("name")
            )
    return []


def _risk_for(tool_name: str, config: Any) -> str:
    if not config:
        return "unknown"
    risk = str(config.tool_risks.get(tool_name) or "unknown").lower()
    if risk in READ_RISK_VALUES:
        return "read"
    return risk


def _runtime_state(item: dict[str, Any]) -> str:
    runtime = item.get("runtime_overlay") if isinstance(item.get("runtime_overlay"), dict) else {}
    return str(runtime.get("state") or "unknown")


def _env_keys(item: dict[str, Any]) -> list[str]:
    env_contract = item.get("env_contract") if isinstance(item.get("env_contract"), dict) else {}
    return _safe_string_list(env_contract.get("env_keys"))


def _evidence(
    tool: dict[str, Any],
    backend: dict[str, Any] | None,
    capability: dict[str, Any],
    receipt: dict[str, Any],
) -> list[str]:
    evidence = ["endpoint:/tools"]
    if capability:
        evidence.append("endpoint:/capabilities")
    if backend:
        evidence.append("endpoint:/backends")
    else:
        evidence.append("orphan:backend_not_found")
    if receipt.get("receipt_id"):
        evidence.append(f"receipt:{receipt['receipt_id']}")
    if tool.get("source") == "capability_fallback":
        evidence.append("fallback:capability")
    return evidence


def _safe_string_list(value: Any) -> list[str]:
    if not isinstance(value, list | set | tuple):
        return []
    return sorted(str(item) for item in value if item)


def _safe_string(value: Any) -> str | None:
    if value in (None, ""):
        return None
    return _redact_secret_fragments(value)


def _safe_int(value: Any) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def _is_number(value: Any) -> bool:
    return isinstance(value, int | float) and not isinstance(value, bool)


def _number_or_none(value: Any) -> int | float | None:
    return value if _is_number(value) else None


def _number_or_zero(value: Any) -> int | float:
    return value if _is_number(value) else 0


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
