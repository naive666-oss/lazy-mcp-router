from __future__ import annotations

import argparse
import json
import stat
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from lazy_mcp_router.mcp_change_doctor import _exception_summary, _safe_fetch
from lazy_mcp_router.router_config import load_router_config
from lazy_mcp_router.runtime_freeze_gate import (
    DEFAULT_REPO_ROOT,
    DEFAULT_ROUTER_BASE_URL,
    _fetch_json,
)

RECEIPT_PERSISTENCE_SCHEMA_VERSION = "step10.47.receipt_persistence.v1"
DEFAULT_OUTPUT_PATH = DEFAULT_REPO_ROOT / "state" / "step10.47-receipt-persistence-foundation.json"
SECRET_FRAGMENTS = ("SECRET_VALUE", "SHOULD_NOT_LEAK", "sk-", "ghp_", "xoxb-")

JsonFetcher = Callable[[str], dict[str, Any]]


def build_receipt_persistence_report(
    *,
    repo_root: Path = DEFAULT_REPO_ROOT,
    router_base_url: str = DEFAULT_ROUTER_BASE_URL,
    output_path: Path = DEFAULT_OUTPUT_PATH,
    write: bool = True,
    fetch_json: JsonFetcher | None = None,
    now: float | None = None,
) -> dict[str, Any]:
    clock = time.time() if now is None else now
    fetch = fetch_json or _fetch_json
    config_path = repo_root / "router.config.toml"
    settings = load_router_config(config_path)
    receipt_path = _resolve_receipt_path(settings.receipts.path, config_path.parent)
    router_status = _safe_fetch(fetch, f"{router_base_url}/status")
    router_payload = (
        router_status.get("payload") if isinstance(router_status.get("payload"), dict) else {}
    )
    file_meta = _file_meta(receipt_path)
    expected_mode = settings.receipts.file_mode
    permission_ok = (
        file_meta["exists"] is False
        or file_meta["mode"] == expected_mode
        or file_meta["mode"] == _normalize_mode(expected_mode)
    )
    checks = {
        "receipt_config_enabled": settings.receipts.enabled is True,
        "receipt_path_configured": bool(settings.receipts.path),
        "receipt_file_permission_hardened": permission_ok,
        "artifact_secret_clean": True,
    }
    warnings = _warnings(
        settings.receipts.enabled,
        router_status,
        router_payload,
        file_meta,
        expected_mode,
    )
    failed_checks = [name for name, ok in checks.items() if ok is not True]
    status = "blocked" if failed_checks else "warn" if warnings else "verified"
    report = {
        "schema_version": RECEIPT_PERSISTENCE_SCHEMA_VERSION,
        "step": "10.47",
        "status": status,
        "generated_at": _iso_utc(clock),
        "ts": clock,
        "mode": "receipt_persistence_foundation",
        "output_path": str(output_path),
        "checks": checks,
        "failed_checks": failed_checks,
        "warnings": warnings,
        "config": {
            "config_path": str(config_path),
            "enabled": settings.receipts.enabled,
            "receipt_path": str(receipt_path),
            "memory_limit": settings.receipts.memory_limit,
            "max_disk_receipts": settings.receipts.max_disk_receipts,
            "max_file_bytes": settings.receipts.max_file_bytes,
            "file_mode": settings.receipts.file_mode,
        },
        "router": {
            "base_url": router_base_url,
            "status_readable": router_status["ok"] is True,
            "status_error": _redact_secret_fragments(router_status.get("error")),
            "router_status": router_payload.get("router_status"),
            "receipt_log_enabled": router_payload.get("receipt_log_enabled"),
            "receipt_log_full": router_payload.get("receipt_log_full"),
            "receipt_count": router_payload.get("receipt_count"),
            "receipt_memory_count": router_payload.get("receipt_memory_count"),
            "receipt_disk_count": router_payload.get("receipt_disk_count"),
            "receipt_log_path": router_payload.get("receipt_log_path"),
            "session_id": router_payload.get("session_id"),
        },
        "receipt_file": file_meta,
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
    parser = argparse.ArgumentParser(prog="step10_47_receipt_persistence_foundation")
    parser.add_argument("--repo-root", default=str(DEFAULT_REPO_ROOT))
    parser.add_argument("--router-url", default=DEFAULT_ROUTER_BASE_URL)
    parser.add_argument("--output")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--pretty", action="store_true")
    args = parser.parse_args(argv)
    repo_root = Path(args.repo_root)
    output_path = (
        Path(args.output) if args.output else repo_root / "state" / DEFAULT_OUTPUT_PATH.name
    )
    try:
        report = build_receipt_persistence_report(
            repo_root=repo_root,
            router_base_url=args.router_url,
            output_path=output_path,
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


def _resolve_receipt_path(path: Path, config_dir: Path) -> Path:
    return path if path.is_absolute() else config_dir / path


def _file_meta(path: Path) -> dict[str, Any]:
    try:
        info = path.stat()
    except OSError:
        return {
            "path": str(path),
            "exists": False,
            "size_bytes": 0,
            "mode": None,
            "permission_hardened": False,
        }
    mode = stat.S_IMODE(info.st_mode)
    return {
        "path": str(path),
        "exists": True,
        "size_bytes": info.st_size,
        "mode": f"{mode:o}",
        "permission_hardened": mode & 0o077 == 0,
    }


def _warnings(
    enabled: bool,
    router_status: dict[str, Any],
    router_payload: dict[str, Any],
    file_meta: dict[str, Any],
    expected_mode: str,
) -> list[str]:
    warnings = []
    if enabled and router_status["ok"] is not True:
        warnings.append("router_status_unavailable")
    if (
        enabled
        and router_status["ok"] is True
        and router_payload.get("receipt_log_enabled") is not True
    ):
        warnings.append("router_receipt_logging_not_active")
    if enabled and router_status["ok"] is True and not router_payload.get("receipt_disk_count"):
        warnings.append("receipt_disk_count_zero")
    if file_meta["exists"] and file_meta.get("mode") != _normalize_mode(expected_mode):
        warnings.append("receipt_file_mode_mismatch")
    return warnings


def _normalize_mode(mode: str) -> str:
    try:
        return f"{int(mode, 8):o}"
    except ValueError:
        return "600"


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
