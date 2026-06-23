from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from lazy_mcp_router.pm2_safe_read import DEFAULT_PM2_HOME, collect_pm2_safe_snapshot
from lazy_mcp_router.redaction import redact_text
from lazy_mcp_router.runtime_freeze_gate import (
    DEFAULT_REPO_ROOT,
    DEFAULT_ROUTER_BASE_URL,
    _fetch_json,
)

PM2_DUMP_HYGIENE_SCHEMA_VERSION = "step10.45_lite.pm2_dump_hygiene_dry_run.v1"
PM2_DUMP_HYGIENE_APPLY_SCHEMA_VERSION = "step10.46.pm2_dump_hygiene_apply.v1"
DEFAULT_OUTPUT_PATH = (
    DEFAULT_REPO_ROOT / "state" / "step10.45-lite-pm2-dump-stale-pid-hygiene-dry-run.json"
)
DEFAULT_APPLY_OUTPUT_PATH = (
    DEFAULT_REPO_ROOT / "state" / "step10.46-pm2-dump-stale-pid-hygiene-apply.json"
)
DEFAULT_PJ_HEALTH_URL = "http://127.0.0.1:7781/api/health"
SENSITIVE_ENV_KEY_RE = re.compile(
    r"(?i)(token|secret|password|api[_-]?key|credential|session|jwt|cookie)"
)
SECRET_VALUE_RE = re.compile(
    r"(SECRET_VALUE|SHOULD_NOT_LEAK|sk-[A-Za-z0-9_-]{8,}|ghp_[A-Za-z0-9_]{8,}|xoxb-[A-Za-z0-9-]{8,})"
)
PID_FILE_RE = re.compile(r"^(?P<name>.+)-(?P<pm_id>\d+)\.pid$")

Runner = Callable[[list[str]], subprocess.CompletedProcess[str]]
JsonFetcher = Callable[[str], dict[str, Any]]


def build_pm2_dump_hygiene_report(
    *,
    repo_root: Path = DEFAULT_REPO_ROOT,
    pm2_home: Path = DEFAULT_PM2_HOME,
    output_path: Path = DEFAULT_OUTPUT_PATH,
    router_url: str = DEFAULT_ROUTER_BASE_URL,
    pj_health_url: str = DEFAULT_PJ_HEALTH_URL,
    write: bool = True,
    runner: Runner | None = None,
    fetch_json: JsonFetcher | None = None,
    now: float | None = None,
) -> dict[str, Any]:
    clock = time.time() if now is None else now
    run = runner or _run
    fetch = fetch_json or _fetch_json
    ps_rows = _collect_ps(run)
    ps_by_pid = {row["pid"]: row for row in ps_rows}
    pm2_safe = collect_pm2_safe_snapshot(pm2_home=pm2_home, runner=run)
    dump = _dump_hygiene(pm2_home / "dump.pm2")
    dump_backup = _dump_hygiene(pm2_home / "dump.pm2.bak")
    pid_files = _pid_file_hygiene(pm2_home / "pids", ps_by_pid, dump["apps"])
    endpoints = _endpoint_health(router_url=router_url, pj_health_url=pj_health_url, fetch=fetch)

    hard_checks = {
        "pm2_safe_to_read": pm2_safe.get("safe_to_call_pm2") is True,
        "dump_pm2_readable": dump["readable"] is True,
        "artifact_secret_clean": True,
        "router_status_ok": endpoints["router_status"].get("payload", {}).get("router_status")
        == "ok",
        "pj_health_ok": endpoints["pj_health"].get("payload", {}).get("status") == "ok",
    }
    warnings = _warnings(dump=dump, dump_backup=dump_backup, pid_files=pid_files)
    report = {
        "schema_version": PM2_DUMP_HYGIENE_SCHEMA_VERSION,
        "step": "10.45-lite",
        "status": "blocked" if _failed_checks(hard_checks) else "warn" if warnings else "verified",
        "generated_at": _iso_utc(clock),
        "ts": clock,
        "mode": "read_only_pm2_dump_stale_pid_hygiene_dry_run",
        "output_path": str(output_path),
        "repo_root": str(repo_root),
        "pm2_home": str(pm2_home),
        "checks": hard_checks,
        "failed_checks": _failed_checks(hard_checks),
        "warnings": warnings,
        "pm2_safe": _pm2_safe_summary(pm2_safe),
        "dump_pm2": dump,
        "dump_pm2_bak": dump_backup,
        "pid_files": pid_files,
        "would_clean_pid_files": [
            row
            for row in pid_files["items"]
            if row["status"] in {"empty_pid_file", "pid_not_running"}
        ],
        "manual_review_pid_files": [
            row for row in pid_files["items"] if row["status"] == "pid_owner_mismatch"
        ],
        "would_redact_or_regenerate_dump": _would_regenerate_dump(dump, dump_backup),
        "endpoint_health": endpoints,
        "final_recommendation": "NO-APPLY",
        "next_step": None,
        "artifact_secret_clean": True,
    }
    report["artifact_secret_clean"] = _artifact_secret_clean(report)
    report["checks"]["artifact_secret_clean"] = report["artifact_secret_clean"]
    report["failed_checks"] = _failed_checks(report["checks"])
    report["final_recommendation"] = _final_recommendation(report)
    report["next_step"] = _next_step(report)
    report["status"] = (
        "blocked"
        if report["failed_checks"]
        else "warn"
        if report["warnings"] or report["final_recommendation"] != "NO-APPLY"
        else "verified"
    )
    if write:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(
            json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
    return report


def build_pm2_dump_hygiene_apply_report(
    *,
    repo_root: Path = DEFAULT_REPO_ROOT,
    pm2_home: Path = DEFAULT_PM2_HOME,
    output_path: Path = DEFAULT_APPLY_OUTPUT_PATH,
    router_url: str = DEFAULT_ROUTER_BASE_URL,
    pj_health_url: str = DEFAULT_PJ_HEALTH_URL,
    write: bool = True,
    runner: Runner | None = None,
    fetch_json: JsonFetcher | None = None,
    now: float | None = None,
) -> dict[str, Any]:
    clock = time.time() if now is None else now
    run = runner or _run
    preflight = build_pm2_dump_hygiene_report(
        repo_root=repo_root,
        pm2_home=pm2_home,
        output_path=DEFAULT_OUTPUT_PATH,
        router_url=router_url,
        pj_health_url=pj_health_url,
        write=False,
        runner=run,
        fetch_json=fetch_json,
        now=clock,
    )
    revalidation = _revalidate_stale_pid_files(preflight["would_clean_pid_files"], run)
    preflight_checks = {
        "preflight_not_blocked": preflight["failed_checks"] == [],
        "pm2_safe_to_read": preflight["pm2_safe"].get("safe_to_call_pm2") is True,
        "no_manual_review_pid_files": preflight["manual_review_pid_files"] == [],
        "stale_pid_revalidated": all(item["ok"] for item in revalidation),
        "artifact_secret_clean": True,
    }
    blocked = _failed_checks(preflight_checks)
    backup: dict[str, Any] = {"created": False, "path": None, "items": []}
    actions: list[dict[str, Any]] = []
    postflight: dict[str, Any] | None = None
    if not blocked:
        backup = _create_apply_backup(
            repo_root=repo_root,
            pm2_home=pm2_home,
            stale_pid_files=preflight["would_clean_pid_files"],
            clock=clock,
        )
        actions = _apply_hygiene(
            pm2_home=pm2_home,
            stale_pid_files=preflight["would_clean_pid_files"],
        )
        postflight = build_pm2_dump_hygiene_report(
            repo_root=repo_root,
            pm2_home=pm2_home,
            output_path=DEFAULT_OUTPUT_PATH,
            router_url=router_url,
            pj_health_url=pj_health_url,
            write=False,
            runner=run,
            fetch_json=fetch_json,
            now=time.time() if now is None else clock,
        )
    checks = dict(preflight_checks)
    if postflight is not None:
        checks.update(
            {
                "backup_created": backup["created"] is True,
                "dump_pm2_hardened": postflight["dump_pm2"].get("permission_hardened") is True,
                "dump_pm2_bak_hardened": postflight["dump_pm2_bak"].get("permission_hardened")
                is True,
                "stale_pid_files_removed": postflight["pid_files"].get("stale_count") == 0,
                "manual_review_still_empty": postflight["manual_review_pid_files"] == [],
                "pm2_still_safe": postflight["pm2_safe"].get("safe_to_call_pm2") is True,
                "router_still_ok": postflight["checks"].get("router_status_ok") is True,
                "pj_still_ok": postflight["checks"].get("pj_health_ok") is True,
            }
        )
    report = {
        "schema_version": PM2_DUMP_HYGIENE_APPLY_SCHEMA_VERSION,
        "step": "10.46",
        "status": "blocked",
        "generated_at": _iso_utc(clock),
        "ts": clock,
        "mode": "pm2_dump_stale_pid_hygiene_apply_no_pm2_restart",
        "output_path": str(output_path),
        "repo_root": str(repo_root),
        "pm2_home": str(pm2_home),
        "checks": checks,
        "failed_checks": _failed_checks(checks),
        "preflight": preflight,
        "revalidation": revalidation,
        "backup": backup,
        "actions": actions,
        "postflight": postflight,
        "forbidden_actions_not_run": [
            "pm2 save",
            "pm2 restart",
            "pm2 reload",
            "pm2 delete",
            "pm2 kill",
        ],
        "rollback_note": _rollback_note(backup),
        "artifact_secret_clean": True,
    }
    report["artifact_secret_clean"] = _artifact_secret_clean(report)
    report["checks"]["artifact_secret_clean"] = report["artifact_secret_clean"]
    report["failed_checks"] = _failed_checks(report["checks"])
    report["status"] = "verified" if not report["failed_checks"] else "blocked"
    if write:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(
            json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="pm2_dump_hygiene_dry_run")
    parser.add_argument("--repo-root", default=str(DEFAULT_REPO_ROOT))
    parser.add_argument("--pm2-home", default=str(DEFAULT_PM2_HOME))
    parser.add_argument("--router-url", default=DEFAULT_ROUTER_BASE_URL)
    parser.add_argument("--pj-health-url", default=DEFAULT_PJ_HEALTH_URL)
    parser.add_argument("--output")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--pretty", action="store_true")
    args = parser.parse_args(argv)
    repo_root = Path(args.repo_root)
    output_path = (
        Path(args.output) if args.output else repo_root / "state" / DEFAULT_OUTPUT_PATH.name
    )
    report = build_pm2_dump_hygiene_report(
        repo_root=repo_root,
        pm2_home=Path(args.pm2_home),
        output_path=output_path,
        router_url=args.router_url,
        pj_health_url=args.pj_health_url,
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
    return 1 if report["status"] == "blocked" else 0


def apply_main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="pm2_dump_hygiene_apply")
    parser.add_argument("--repo-root", default=str(DEFAULT_REPO_ROOT))
    parser.add_argument("--pm2-home", default=str(DEFAULT_PM2_HOME))
    parser.add_argument("--router-url", default=DEFAULT_ROUTER_BASE_URL)
    parser.add_argument("--pj-health-url", default=DEFAULT_PJ_HEALTH_URL)
    parser.add_argument("--output")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--pretty", action="store_true")
    args = parser.parse_args(argv)
    repo_root = Path(args.repo_root)
    output_path = (
        Path(args.output) if args.output else repo_root / "state" / DEFAULT_APPLY_OUTPUT_PATH.name
    )
    if args.dry_run:
        report = build_pm2_dump_hygiene_report(
            repo_root=repo_root,
            pm2_home=Path(args.pm2_home),
            output_path=output_path,
            router_url=args.router_url,
            pj_health_url=args.pj_health_url,
            write=False,
        )
    else:
        report = build_pm2_dump_hygiene_apply_report(
            repo_root=repo_root,
            pm2_home=Path(args.pm2_home),
            output_path=output_path,
            router_url=args.router_url,
            pj_health_url=args.pj_health_url,
            write=True,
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
    return 1 if report["status"] == "blocked" else 0


def _run(cmd: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        check=False,
        text=True,
        capture_output=True,
        stdin=subprocess.DEVNULL,
    )


def _collect_ps(run: Runner) -> list[dict[str, Any]]:
    proc = run(["ps", "-eo", "pid,ppid,etime,lstart,cmd"])
    if proc.returncode != 0:
        return []
    rows = []
    for line in proc.stdout.splitlines()[1:]:
        row = _parse_ps_line(line)
        if row:
            rows.append(row)
    return rows


def _parse_ps_line(line: str) -> dict[str, Any] | None:
    parts = line.strip().split(None, 8)
    if len(parts) < 9:
        return None
    try:
        pid = int(parts[0])
        ppid = int(parts[1])
    except ValueError:
        return None
    return {
        "pid": pid,
        "ppid": ppid,
        "elapsed": parts[2],
        "started": " ".join(parts[3:8]),
        "cmd": redact_text(parts[8]),
    }


def _dump_hygiene(path: Path) -> dict[str, Any]:
    meta = _file_meta(path)
    row: dict[str, Any] = {
        "path": str(path),
        "present": path.exists(),
        **meta,
        "readable": False,
        "app_count": 0,
        "apps": [],
        "sensitive_env_app_count": 0,
        "sensitive_env_key_count": 0,
        "secret_value_patterns_detected": False,
        "error": None,
    }
    if not path.exists():
        return row
    try:
        text = path.read_text(encoding="utf-8")
        row["secret_value_patterns_detected"] = SECRET_VALUE_RE.search(text) is not None
        payload = json.loads(text)
    except Exception as exc:
        row["error"] = _exception_summary(exc)
        return row
    apps = [_dump_app_summary(item) for item in payload if isinstance(item, dict)]
    sensitive_key_count = sum(len(item["sensitive_env_keys"]) for item in apps)
    row.update(
        {
            "readable": True,
            "app_count": len(apps),
            "apps": apps,
            "sensitive_env_app_count": sum(1 for item in apps if item["sensitive_env_keys"]),
            "sensitive_env_key_count": sensitive_key_count,
        }
    )
    return row


def _dump_app_summary(item: dict[str, Any]) -> dict[str, Any]:
    env = item.get("env") if isinstance(item.get("env"), dict) else {}
    sensitive_keys = sorted(key for key in env if SENSITIVE_ENV_KEY_RE.search(str(key)))
    return {
        "name": _safe_string(item.get("name")),
        "pm_id": _int_or_none(item.get("pm_id")),
        "pm_cwd": _safe_string(item.get("pm_cwd") or item.get("cwd")),
        "pm_exec_path": _safe_string(item.get("pm_exec_path")),
        "pm_pid_path": _safe_string(item.get("pm_pid_path")),
        "status": _safe_string(item.get("status")),
        "sensitive_env_keys": [_safe_string(key) for key in sensitive_keys],
        "sensitive_env_key_count": len(sensitive_keys),
        "secret_value_patterns_detected": _env_has_secret_value_patterns(env),
    }


def _pid_file_hygiene(
    pid_dir: Path,
    ps_by_pid: dict[int, dict[str, Any]],
    dump_apps: list[dict[str, Any]],
) -> dict[str, Any]:
    items = []
    dump_by_pid_path = {
        str(app.get("pm_pid_path")): app for app in dump_apps if app.get("pm_pid_path")
    }
    if pid_dir.exists():
        for path in sorted(pid_dir.glob("*.pid")):
            items.append(_pid_file_row(path, ps_by_pid, dump_by_pid_path))
    return {
        "pid_dir": str(pid_dir),
        "count": len(items),
        "live_count": sum(1 for item in items if item["status"] == "live"),
        "stale_count": sum(
            1 for item in items if item["status"] in {"empty_pid_file", "pid_not_running"}
        ),
        "manual_review_count": sum(1 for item in items if item["status"] == "pid_owner_mismatch"),
        "items": items,
    }


def _pid_file_row(
    path: Path,
    ps_by_pid: dict[int, dict[str, Any]],
    dump_by_pid_path: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    pid = _read_pid_file(path)
    app_name = _app_name_from_pid_file(path.name)
    expected_app = dump_by_pid_path.get(str(path))
    base = {
        "path": str(path),
        "name": path.name,
        "app_name": app_name,
        "pid": pid,
        "expected_pm_exec_path": expected_app.get("pm_exec_path") if expected_app else None,
        "process_cmd": None,
        "status": "live",
        "reason": None,
    }
    if pid is None:
        return {**base, "status": "empty_pid_file", "reason": "pid file is empty or invalid"}
    process = ps_by_pid.get(pid)
    if not process:
        return {**base, "status": "pid_not_running", "reason": "pid is absent from process table"}
    base["process_cmd"] = process["cmd"]
    if expected_app and not _process_matches_expected(process["cmd"], expected_app, app_name):
        return {
            **base,
            "status": "pid_owner_mismatch",
            "reason": "pid command does not match dump app",
        }
    return base


def _process_matches_expected(cmd: str, expected_app: dict[str, Any], app_name: str) -> bool:
    markers = [
        str(expected_app.get("pm_exec_path") or ""),
        Path(str(expected_app.get("pm_exec_path") or "")).name,
        app_name,
    ]
    return any(marker and marker in cmd for marker in markers)


def _endpoint_health(*, router_url: str, pj_health_url: str, fetch: JsonFetcher) -> dict[str, Any]:
    return {
        "router_status": _safe_fetch(fetch, f"{router_url}/status"),
        "pj_health": _safe_fetch(fetch, pj_health_url),
    }


def _safe_fetch(fetch: JsonFetcher, url: str) -> dict[str, Any]:
    try:
        return {"ok": True, "payload": _sanitize_payload(fetch(url)), "error": None}
    except Exception as exc:
        return {"ok": False, "payload": {}, "error": _exception_summary(exc)}


def _sanitize_payload(payload: Any) -> Any:
    if isinstance(payload, dict):
        return {str(key): _sanitize_payload(value) for key, value in payload.items()}
    if isinstance(payload, list):
        return [_sanitize_payload(item) for item in payload]
    if isinstance(payload, str):
        return redact_text(payload)
    return payload


def _pm2_safe_summary(snapshot: dict[str, Any]) -> dict[str, Any]:
    return {
        "ok": snapshot.get("ok"),
        "safe_to_call_pm2": snapshot.get("safe_to_call_pm2"),
        "skip_reason": snapshot.get("skip_reason"),
        "daemon_count": snapshot.get("daemon_count"),
        "daemon_pids": snapshot.get("daemon_pids"),
        "pm2_pid_file_pid": snapshot.get("pm2_pid_file_pid"),
        "socket_summary": snapshot.get("socket_summary"),
        "visible_app_count": snapshot.get("visible_app_count"),
        "visible_app_names": snapshot.get("visible_app_names"),
    }


def _would_regenerate_dump(dump: dict[str, Any], dump_backup: dict[str, Any]) -> dict[str, Any]:
    reasons = []
    if (
        dump.get("secret_value_patterns_detected") or dump.get("sensitive_env_key_count", 0) > 0
    ) and not dump.get("permission_hardened"):
        reasons.append("dump_pm2_contains_sensitive_env")
    if (
        dump_backup.get("secret_value_patterns_detected")
        or dump_backup.get("sensitive_env_key_count", 0) > 0
    ) and not dump_backup.get("permission_hardened"):
        reasons.append("dump_pm2_bak_contains_sensitive_env")
    return {
        "recommended": bool(reasons),
        "reasons": reasons,
        "apply_step": "Step 10.46 sanitize dump apply",
        "execute_now": False,
    }


def _warnings(
    *,
    dump: dict[str, Any],
    dump_backup: dict[str, Any],
    pid_files: dict[str, Any],
) -> list[str]:
    warnings = []
    if dump.get("sensitive_env_key_count", 0) > 0 and not dump.get("permission_hardened"):
        warnings.append("dump_pm2_contains_sensitive_env_keys")
    if dump.get("secret_value_patterns_detected") and not dump.get("permission_hardened"):
        warnings.append("dump_pm2_contains_secret_value_patterns_sanitized")
    if dump_backup.get("sensitive_env_key_count", 0) > 0 and not dump_backup.get(
        "permission_hardened"
    ):
        warnings.append("dump_pm2_bak_contains_sensitive_env_keys")
    if pid_files.get("stale_count", 0) > 0:
        warnings.append("stale_pid_files_detected")
    if pid_files.get("manual_review_count", 0) > 0:
        warnings.append("pid_owner_mismatch_requires_manual_review")
    return warnings


def _revalidate_stale_pid_files(
    rows: list[dict[str, Any]],
    run: Runner,
) -> list[dict[str, Any]]:
    ps_by_pid = {row["pid"]: row for row in _collect_ps(run)}
    revalidated = []
    for row in rows:
        path = Path(row["path"])
        pid = _read_pid_file(path)
        if not path.exists():
            revalidated.append({**row, "ok": True, "revalidated_status": "already_absent"})
            continue
        if pid is None:
            revalidated.append({**row, "ok": True, "revalidated_status": "empty_pid_file"})
            continue
        if pid not in ps_by_pid:
            revalidated.append({**row, "ok": True, "revalidated_status": "pid_not_running"})
            continue
        revalidated.append(
            {
                **row,
                "ok": False,
                "revalidated_status": "pid_now_running",
                "process_cmd": ps_by_pid[pid]["cmd"],
            }
        )
    return revalidated


def _create_apply_backup(
    *,
    repo_root: Path,
    pm2_home: Path,
    stale_pid_files: list[dict[str, Any]],
    clock: float,
) -> dict[str, Any]:
    backup_dir = repo_root / "state" / "step10.46-backups" / _timestamp_for_path(clock)
    pid_backup_dir = backup_dir / "pids"
    pid_backup_dir.mkdir(parents=True, exist_ok=False)
    backup_dir.chmod(0o700)
    pid_backup_dir.chmod(0o700)
    items = []
    for source in (pm2_home / "dump.pm2", pm2_home / "dump.pm2.bak"):
        if source.exists():
            items.append(_copy_backup_item(source, backup_dir / source.name))
    for row in stale_pid_files:
        source = Path(row["path"])
        if source.exists():
            items.append(_copy_backup_item(source, pid_backup_dir / source.name))
    return {"created": True, "path": str(backup_dir), "items": items}


def _copy_backup_item(source: Path, destination: Path) -> dict[str, Any]:
    before = _file_meta(source)
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(source, destination)
    destination.chmod(0o600)
    return {
        "source": str(source),
        "destination": str(destination),
        "source_meta": before,
        "backup_meta": _file_meta(destination),
        "sha256": _file_hash(destination),
    }


def _apply_hygiene(
    *,
    pm2_home: Path,
    stale_pid_files: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    actions = []
    for path in (pm2_home / "dump.pm2", pm2_home / "dump.pm2.bak"):
        if path.exists():
            before = _file_meta(path)
            path.chmod(0o600)
            actions.append(
                {
                    "action": "chmod",
                    "path": str(path),
                    "mode_before": before.get("mode"),
                    "mode_after": _file_meta(path).get("mode"),
                }
            )
    for row in stale_pid_files:
        path = Path(row["path"])
        if not path.exists():
            actions.append({"action": "unlink", "path": str(path), "status": "already_absent"})
            continue
        before = _file_meta(path)
        path.unlink()
        actions.append(
            {
                "action": "unlink",
                "path": str(path),
                "status": "removed",
                "source_meta": before,
            }
        )
    return actions


def _rollback_note(backup: dict[str, Any]) -> dict[str, Any]:
    return {
        "backup_path": backup.get("path"),
        "manual_restore_only": True,
        "outline": [
            "copy selected files from backup_path back to their source paths",
            "restore file modes from source_meta if needed",
            "run pm2_dump_hygiene_dry_run and pm2_control_plane_doctor",
        ],
    }


def _final_recommendation(report: dict[str, Any]) -> str:
    if report["failed_checks"] or report["manual_review_pid_files"]:
        return "NEED-MANUAL-REVIEW"
    if report["would_clean_pid_files"] or report["would_redact_or_regenerate_dump"]["recommended"]:
        return "READY-FOR-10.46-APPLY"
    return "NO-APPLY"


def _next_step(report: dict[str, Any]) -> str:
    if report["final_recommendation"] == "READY-FOR-10.46-APPLY":
        return "Step 10.46 PM2 dump/pid hygiene apply with explicit backup"
    if report["final_recommendation"] == "NEED-MANUAL-REVIEW":
        return "Review failed_checks/manual_review_pid_files before any apply"
    return "Freeze; keep weekly refresh"


def _failed_checks(checks: dict[str, bool]) -> list[str]:
    return [name for name, ok in checks.items() if ok is not True]


def _artifact_secret_clean(report: dict[str, Any]) -> bool:
    return SECRET_VALUE_RE.search(json.dumps(report, ensure_ascii=False, sort_keys=True)) is None


def _file_meta(path: Path) -> dict[str, Any]:
    try:
        stat_result = path.stat()
    except OSError:
        return {
            "mode": None,
            "permission_hardened": False,
            "size": None,
            "mtime": None,
        }
    mode = stat_result.st_mode & 0o777
    return {
        "mode": f"{mode:03o}",
        "permission_hardened": (mode & 0o077) == 0,
        "size": stat_result.st_size,
        "mtime": stat_result.st_mtime,
    }


def _file_hash(path: Path) -> str | None:
    try:
        return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return None


def _env_has_secret_value_patterns(env: dict[Any, Any]) -> bool:
    return SECRET_VALUE_RE.search(json.dumps(list(env.values()), ensure_ascii=False)) is not None


def _app_name_from_pid_file(name: str) -> str:
    match = PID_FILE_RE.match(name)
    return match.group("name") if match else name.removesuffix(".pid")


def _read_pid_file(path: Path) -> int | None:
    try:
        text = path.read_text(encoding="utf-8").strip()
        return int(text) if text else None
    except Exception:
        return None


def _safe_string(value: Any) -> str:
    return redact_text(str(value)) if value is not None else ""


def _exception_summary(exc: Exception) -> str:
    text = str(exc).strip() or type(exc).__name__
    return redact_text(f"{type(exc).__name__}: {text}")[:240]


def _int_or_none(value: Any) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _iso_utc(ts: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))


def _timestamp_for_path(ts: float) -> str:
    return time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(ts))


if __name__ == "__main__":
    raise SystemExit(main())
