from __future__ import annotations

import argparse
import json
import time
from collections import Counter
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from lazy_mcp_router.mcp_change_doctor import _exception_summary, _safe_fetch
from lazy_mcp_router.runtime_freeze_gate import DEFAULT_REPO_ROOT, _fetch_json

MCP_RECEIPT_INSPECTOR_SCHEMA_VERSION = "step10.48.mcp_receipt_inspector.v1"
DEFAULT_RECEIPT_PATH = DEFAULT_REPO_ROOT / "state" / "receipts" / "router-receipts.jsonl"
DEFAULT_OUTPUT_PATH = DEFAULT_REPO_ROOT / "state" / "step10.48-mcp-replay-receipt-inspector.json"
SECRET_FRAGMENTS = ("SECRET_VALUE", "SHOULD_NOT_LEAK", "sk-", "ghp_", "xoxb-")

JsonFetcher = Callable[[str], dict[str, Any]]


def build_mcp_receipt_inspector_report(
    *,
    receipt_path: Path = DEFAULT_RECEIPT_PATH,
    router_base_url: str | None = None,
    output_path: Path = DEFAULT_OUTPUT_PATH,
    recent: int = 50,
    backend_id: str | None = None,
    tool_id: str | None = None,
    status: str | None = None,
    kind: str | None = None,
    receipt_id: str | None = None,
    since: str | None = None,
    write: bool = True,
    fetch_json: JsonFetcher | None = None,
    now: float | None = None,
) -> dict[str, Any]:
    clock = time.time() if now is None else now
    since_ts = _parse_since(since, now=clock) if since else None
    disk_receipts, disk_warnings = _read_jsonl(receipt_path)
    router_receipts, router_warning = _fetch_router_receipts(router_base_url, fetch_json)
    receipts = _dedupe_receipts([*disk_receipts, *router_receipts])
    filtered = _filter_receipts(
        receipts,
        backend_id=backend_id,
        tool_id=tool_id,
        status=status,
        kind=kind,
        receipt_id=receipt_id,
        since_ts=since_ts,
    )
    filtered = sorted(filtered, key=lambda row: row.get("ts") or 0)[-max(0, recent) :]
    items = [_safe_item(item) for item in filtered]
    warnings = disk_warnings + ([router_warning] if router_warning else [])
    summary = _summary(items, source=_source(disk_receipts, router_receipts))
    checks = {
        "artifact_secret_clean": True,
        "source_available": bool(disk_receipts or router_receipts),
    }
    failed_checks = [name for name, ok in checks.items() if ok is not True]
    report = {
        "schema_version": MCP_RECEIPT_INSPECTOR_SCHEMA_VERSION,
        "step": "10.48",
        "status": "blocked" if failed_checks else "warn" if warnings else "verified",
        "generated_at": _iso_utc(clock),
        "ts": clock,
        "mode": "read_only_receipt_inspector",
        "output_path": str(output_path),
        "checks": checks,
        "failed_checks": failed_checks,
        "warnings": warnings,
        "filters": {
            "recent": recent,
            "backend_id": backend_id,
            "tool_id": tool_id,
            "status": status,
            "kind": kind,
            "receipt_id": receipt_id,
            "since": since,
            "since_ts": since_ts,
        },
        "sources": {
            "receipt_path": str(receipt_path),
            "disk_count": len(disk_receipts),
            "router_url": router_base_url,
            "router_count": len(router_receipts),
        },
        "summary": summary,
        "items": items,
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
    parser = argparse.ArgumentParser(prog="mcp_receipt_inspector")
    parser.add_argument("--receipt-path", default=str(DEFAULT_RECEIPT_PATH))
    parser.add_argument("--router-url")
    parser.add_argument("--output", default=str(DEFAULT_OUTPUT_PATH))
    parser.add_argument("--recent", type=int, default=50)
    parser.add_argument("--backend-id")
    parser.add_argument("--tool-id")
    parser.add_argument("--status")
    parser.add_argument("--kind")
    parser.add_argument("--receipt-id")
    parser.add_argument("--since")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--pretty", action="store_true")
    args = parser.parse_args(argv)
    try:
        report = build_mcp_receipt_inspector_report(
            receipt_path=Path(args.receipt_path),
            router_base_url=args.router_url,
            output_path=Path(args.output),
            recent=args.recent,
            backend_id=args.backend_id,
            tool_id=args.tool_id,
            status=args.status,
            kind=args.kind,
            receipt_id=args.receipt_id,
            since=args.since,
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


def _read_jsonl(path: Path) -> tuple[list[dict[str, Any]], list[str]]:
    if not path.exists():
        return [], ["receipt_file_missing"]
    receipts = []
    warnings = []
    for line_no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        try:
            payload = json.loads(line)
        except json.JSONDecodeError:
            warnings.append(f"corrupt_jsonl_line:{line_no}")
            continue
        if isinstance(payload, dict):
            receipts.append(payload)
    return receipts, warnings


def _fetch_router_receipts(
    router_base_url: str | None,
    fetch_json: JsonFetcher | None,
) -> tuple[list[dict[str, Any]], str | None]:
    if not router_base_url:
        return [], None
    fetched = _safe_fetch(fetch_json or _fetch_json, f"{router_base_url}/receipts/recent")
    if fetched["ok"] is not True:
        return [], "router_receipts_unavailable"
    payload = fetched.get("payload")
    items = payload.get("items") if isinstance(payload, dict) else None
    if not isinstance(items, list):
        return [], "router_receipts_invalid_shape"
    return [item for item in items if isinstance(item, dict)], None


def _dedupe_receipts(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen = set()
    out = []
    for row in rows:
        receipt_id = str(row.get("receipt_id") or "")
        key = receipt_id or json.dumps(_safe_item(row), sort_keys=True, ensure_ascii=False)
        if key in seen:
            continue
        seen.add(key)
        out.append(row)
    return out


def _filter_receipts(
    rows: list[dict[str, Any]],
    *,
    backend_id: str | None,
    tool_id: str | None,
    status: str | None,
    kind: str | None,
    receipt_id: str | None,
    since_ts: float | None,
) -> list[dict[str, Any]]:
    out = []
    for row in rows:
        if backend_id and row.get("backend_id") != backend_id:
            continue
        if tool_id and row.get("tool_id") != tool_id:
            continue
        if status and row.get("status") != status:
            continue
        if kind and row.get("kind") != kind:
            continue
        if receipt_id and row.get("receipt_id") != receipt_id:
            continue
        if since_ts is not None and _number_or_zero(row.get("ts")) < since_ts:
            continue
        out.append(row)
    return out


def _safe_item(item: dict[str, Any]) -> dict[str, Any]:
    required = ("receipt_id", "kind", "backend_id", "status", "ts")
    return {
        "receipt_id": str(item.get("receipt_id") or ""),
        "ts": item.get("ts") if _is_number(item.get("ts")) else None,
        "kind": str(item.get("kind") or ""),
        "backend_id": str(item.get("backend_id") or ""),
        "tool_id": str(item.get("tool_id") or "") or None,
        "status": str(item.get("status") or "unknown"),
        "latency_ms": item.get("latency_ms") if _is_number(item.get("latency_ms")) else None,
        "failure_reason": _safe_string(item.get("failure_reason")),
        "policy_decision": _safe_string(item.get("policy_decision")),
        "policy_reason": _safe_string(item.get("policy_reason")),
        "redaction_status": str(item.get("redaction_status") or "unknown"),
        "input_hash": _safe_hash(item.get("input_hash")),
        "output_hash": _safe_hash(item.get("output_hash")),
        "schema_hash": _safe_hash(item.get("schema_hash")),
        "replay_status": "full" if all(item.get(key) for key in required) else "partial",
    }


def _summary(items: list[dict[str, Any]], *, source: str) -> dict[str, Any]:
    latencies = sorted(
        item["latency_ms"] for item in items if isinstance(item.get("latency_ms"), int | float)
    )
    return {
        "total": len(items),
        "matched": len(items),
        "source": source,
        "backend_counts": dict(Counter(str(item.get("backend_id") or "") for item in items)),
        "status_counts": dict(Counter(str(item.get("status") or "unknown") for item in items)),
        "kind_counts": dict(Counter(str(item.get("kind") or "") for item in items)),
        "latency_p50_ms": _percentile(latencies, 0.50),
        "latency_p95_ms": _percentile(latencies, 0.95),
        "failure_count": sum(1 for item in items if item.get("failure_reason")),
    }


def _percentile(values: list[int | float], pct: float) -> int | float | None:
    if not values:
        return None
    index = min(len(values) - 1, round((len(values) - 1) * pct))
    return values[index]


def _source(disk_receipts: list[dict[str, Any]], router_receipts: list[dict[str, Any]]) -> str:
    if disk_receipts and router_receipts:
        return "mixed"
    if disk_receipts:
        return "disk"
    if router_receipts:
        return "memory"
    return "none"


def _parse_since(value: str, *, now: float) -> float:
    try:
        return now - float(value)
    except ValueError:
        pass
    text = value.replace("Z", "+00:00")
    return datetime.fromisoformat(text).astimezone(UTC).timestamp()


def _safe_string(value: Any) -> str | None:
    if value in (None, ""):
        return None
    text = str(value)[:240]
    for fragment in SECRET_FRAGMENTS:
        text = text.replace(fragment, "[redacted]")
    return text


def _safe_hash(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    return value if value.startswith("sha256:") else None


def _number_or_zero(value: Any) -> float:
    return float(value) if _is_number(value) else 0.0


def _is_number(value: Any) -> bool:
    return isinstance(value, int | float) and not isinstance(value, bool)


def _artifact_secret_clean(report: dict[str, Any]) -> bool:
    text = json.dumps(report, ensure_ascii=False, sort_keys=True)
    return not any(fragment in text for fragment in SECRET_FRAGMENTS)


def _iso_utc(ts: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))


if __name__ == "__main__":
    raise SystemExit(main())
