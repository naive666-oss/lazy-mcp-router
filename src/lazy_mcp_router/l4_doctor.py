from __future__ import annotations

import json
import os
import subprocess
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from lazy_mcp_router.mcp_capability_catalog_v1 import build_mcp_capability_catalog_v1_report
from lazy_mcp_router.mcp_change_doctor import build_mcp_change_doctor_report
from lazy_mcp_router.runtime_freeze_gate import (
    DEFAULT_PJ_MCP_LAZY_V2_URL,
    DEFAULT_REPO_ROOT,
    DEFAULT_ROUTER_BASE_URL,
)

L4_DOCTOR_SCHEMA_VERSION = "lazy_mcp_router.l4_doctor.v1"
DEFAULT_OUTPUT_PATH = DEFAULT_REPO_ROOT / "state" / "l4-doctor.json"
SECRET_FRAGMENTS = ("SECRET_VALUE", "SHOULD_NOT_LEAK", "sk-", "ghp_", "xoxb-")

QualityRunner = Callable[[Path], list[dict[str, Any]]]


def build_l4_doctor_report(
    *,
    repo_root: Path = DEFAULT_REPO_ROOT,
    codex_dir: Path = Path("/home/crazy/.codex"),
    router_base_url: str = DEFAULT_ROUTER_BASE_URL,
    pj_url: str = DEFAULT_PJ_MCP_LAZY_V2_URL,
    output_path: Path = DEFAULT_OUTPUT_PATH,
    doctor_report: dict[str, Any] | None = None,
    catalog_report: dict[str, Any] | None = None,
    full: bool = False,
    write: bool = False,
    fetch_json: Callable[[str], dict[str, Any]] | None = None,
    quality_runner: QualityRunner | None = None,
    now: float | None = None,
) -> dict[str, Any]:
    clock = time.time() if now is None else now
    doctor = doctor_report or build_mcp_change_doctor_report(
        repo_root=repo_root,
        codex_dir=codex_dir,
        router_base_url=router_base_url,
        pj_url=pj_url,
        output_path=repo_root / "state" / "step10.36-mcp-change-doctor.json",
        write=False,
        fetch_json=fetch_json,
        now=clock,
    )
    catalog = catalog_report or build_mcp_capability_catalog_v1_report(
        repo_root=repo_root,
        router_base_url=router_base_url,
        output_path=repo_root / "state" / "step10.49-mcp-capability-catalog-v1.json",
        write=False,
        fetch_json=fetch_json,
        now=clock,
    )
    quality = _quality_report(repo_root, full=full, runner=quality_runner)
    checks = _checks(repo_root, doctor, catalog, quality, full=full)
    hard_blockers = _hard_blockers(doctor, catalog, checks)
    soft_blockers = _soft_blockers(doctor, catalog, checks, quality, full=full)
    current_level = _current_level(hard_blockers, soft_blockers, checks, full=full)
    status = "blocked" if hard_blockers else "verified" if current_level == "L4" else "warn"
    report = {
        "schema_version": L4_DOCTOR_SCHEMA_VERSION,
        "status": status,
        "generated_at": _iso_utc(clock),
        "ts": clock,
        "mode": "full" if full else "fast",
        "current_level": current_level,
        "summary": {
            "current_level": current_level,
            "status": status,
            "hard_blocker_count": len(hard_blockers),
            "soft_blocker_count": len(soft_blockers),
            "next_actions": _next_actions(hard_blockers, soft_blockers, full=full),
        },
        "checks": checks,
        "hard_blockers": hard_blockers,
        "soft_blockers": soft_blockers,
        "next_actions": _next_actions(hard_blockers, soft_blockers, full=full),
        "doctor": _doctor_summary(doctor),
        "catalog": _catalog_summary(catalog),
        "quality": quality,
        "output_path": str(output_path),
        "artifact_secret_clean": True,
    }
    report["artifact_secret_clean"] = _artifact_secret_clean(report)
    if not report["artifact_secret_clean"]:
        report["status"] = "blocked"
        report["hard_blockers"].append("artifact_secret_clean")
        report["checks"]["artifact_secret_clean"] = False
    if write:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(
            json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
    return report


def run_default_quality_checks(repo_root: Path) -> list[dict[str, Any]]:
    env = os.environ.copy()
    env.setdefault("UV_CACHE_DIR", "/tmp/uv-cache")
    commands = [
        ("ruff", ["uv", "run", "ruff", "check", "."]),
        ("pytest", ["uv", "run", "pytest", "-q"]),
    ]
    rows = []
    for name, command in commands:
        try:
            completed = subprocess.run(
                command,
                cwd=repo_root,
                env=env,
                text=True,
                capture_output=True,
                timeout=180,
                check=False,
            )
        except Exception as exc:
            rows.append(
                {
                    "name": name,
                    "command": command,
                    "ok": False,
                    "error": type(exc).__name__,
                }
            )
            continue
        rows.append(
            {
                "name": name,
                "command": command,
                "ok": completed.returncode == 0,
                "returncode": completed.returncode,
                "stdout_tail": completed.stdout[-1200:],
                "stderr_tail": completed.stderr[-1200:],
            }
        )
    return rows


def _quality_report(
    repo_root: Path,
    *,
    full: bool,
    runner: QualityRunner | None,
) -> dict[str, Any]:
    if not full:
        return {"mode": "skipped", "checks": {}, "failed_checks": []}
    rows = (runner or run_default_quality_checks)(repo_root)
    checks = {str(row.get("name")): row for row in rows}
    failed = [name for name, row in checks.items() if row.get("ok") is not True]
    return {"mode": "full", "checks": checks, "failed_checks": failed}


def _checks(
    repo_root: Path,
    doctor: dict[str, Any],
    catalog: dict[str, Any],
    quality: dict[str, Any],
    *,
    full: bool,
) -> dict[str, bool]:
    checks = {
        "change_doctor_not_blocked": doctor.get("status") != "blocked",
        "change_doctor_failed_checks_empty": _safe_list(doctor.get("failed_checks")) == [],
        "catalog_not_blocked": catalog.get("status") != "blocked",
        "catalog_failed_checks_empty": _safe_list(catalog.get("failed_checks")) == [],
        "artifact_secret_clean": True,
    }
    if full:
        checks.update(
            {
                "quality_checks_pass": quality.get("failed_checks") == [],
                "git_url_install_docs_present": _git_url_install_docs_present(repo_root),
                "clean_room_smoke_verified": _clean_room_smoke_verified(repo_root),
            }
        )
    return checks


def _hard_blockers(
    doctor: dict[str, Any],
    catalog: dict[str, Any],
    checks: dict[str, bool],
) -> list[str]:
    blockers = []
    if doctor.get("status") == "blocked":
        blockers.append("change_doctor_blocked")
    blockers.extend(f"change_doctor:{item}" for item in _safe_list(doctor.get("failed_checks")))
    if catalog.get("status") == "blocked":
        blockers.append("catalog_blocked")
    blockers.extend(f"catalog:{item}" for item in _safe_list(catalog.get("failed_checks")))
    if checks.get("artifact_secret_clean") is not True:
        blockers.append("artifact_secret_clean")
    return sorted(set(blockers))


def _soft_blockers(
    doctor: dict[str, Any],
    catalog: dict[str, Any],
    checks: dict[str, bool],
    quality: dict[str, Any],
    *,
    full: bool,
) -> list[str]:
    blockers = []
    blockers.extend(f"doctor_warning:{item}" for item in _safe_list(doctor.get("warnings")))
    blockers.extend(f"catalog_warning:{item}" for item in _safe_list(catalog.get("warnings")))
    if not full:
        blockers.append("full_verification_not_run")
    if full:
        blockers.extend(f"quality:{item}" for item in _safe_list(quality.get("failed_checks")))
        if checks.get("git_url_install_docs_present") is not True:
            blockers.append("git_url_install_docs_missing")
        if checks.get("clean_room_smoke_verified") is not True:
            blockers.append("clean_room_smoke_missing")
    return sorted(set(blockers))


def _current_level(
    hard_blockers: list[str],
    soft_blockers: list[str],
    checks: dict[str, bool],
    *,
    full: bool,
) -> str:
    if hard_blockers:
        return "L3.5"
    if not full:
        return "L3.5"
    if (
        checks.get("quality_checks_pass") is True
        and checks.get("git_url_install_docs_present") is True
        and checks.get("clean_room_smoke_verified") is True
        and not soft_blockers
    ):
        return "L4"
    if checks.get("quality_checks_pass") is True:
        return "L4-ready"
    return "L3.5"


def _next_actions(
    hard_blockers: list[str],
    soft_blockers: list[str],
    *,
    full: bool,
) -> list[str]:
    if hard_blockers:
        return ["fix_hard_blockers", "rerun_lazy_mcp_router_doctor"]
    if not full:
        return ["run_doctor_full", "review_catalog", "review_onboard_plan"]
    actions = []
    if any(item.startswith("quality:ruff") for item in soft_blockers):
        actions.append("fix_ruff")
    if any(item.startswith("quality:pytest") for item in soft_blockers):
        actions.append("fix_pytest")
    if "git_url_install_docs_missing" in soft_blockers:
        actions.append("add_git_url_install_docs")
    if "clean_room_smoke_missing" in soft_blockers:
        actions.append("run_clean_room_smoke")
    return actions or ["freeze_l4_baseline"]


def _doctor_summary(report: dict[str, Any]) -> dict[str, Any]:
    return {
        "status": str(report.get("status") or "unknown"),
        "failed_checks": _safe_list(report.get("failed_checks")),
        "warnings": _safe_list(report.get("warnings")),
        "default_mcp_servers": _safe_list(report.get("default_mcp_servers")),
    }


def _catalog_summary(report: dict[str, Any]) -> dict[str, Any]:
    summary = report.get("summary") if isinstance(report.get("summary"), dict) else {}
    return {
        "status": str(report.get("status") or "unknown"),
        "failed_checks": _safe_list(report.get("failed_checks")),
        "warnings": _safe_list(report.get("warnings")),
        "tool_count": _safe_int(summary.get("tool_count")),
        "backend_count": _safe_int(summary.get("backend_count")),
    }


def _git_url_install_docs_present(repo_root: Path) -> bool:
    for path in (repo_root / "README.md", repo_root / "docs" / "quickstart.md"):
        try:
            text = path.read_text(encoding="utf-8").lower()
        except OSError:
            continue
        if "uv tool install git+" in text and "lazy-mcp-router doctor" in text:
            return True
    return False


def _clean_room_smoke_verified(repo_root: Path) -> bool:
    path = repo_root / "state" / "step10.10.5-clean-room-smoke.json"
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return False
    if payload.get("status") == "verified" and _safe_list(payload.get("failed_checks")) == []:
        return True
    smoke_result = payload.get("smoke_result")
    if not isinstance(smoke_result, dict):
        return False
    return (
        payload.get("status") == "ok"
        and smoke_result.get("load_ok") is True
        and smoke_result.get("call_ok") is True
        and not smoke_result.get("error")
    )


def _artifact_secret_clean(report: dict[str, Any]) -> bool:
    text = json.dumps(report, ensure_ascii=False)
    return not any(fragment in text for fragment in SECRET_FRAGMENTS)


def _safe_list(value: Any) -> list[str]:
    if not isinstance(value, list):
        return []
    return sorted(str(item) for item in value if item)


def _safe_int(value: Any) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def _iso_utc(ts: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))
