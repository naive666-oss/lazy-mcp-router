from __future__ import annotations

import argparse
import json
import re
import subprocess
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from lazy_mcp_router.mcp_change_doctor import _exception_summary
from lazy_mcp_router.pm2_safe_read import collect_pm2_safe_snapshot
from lazy_mcp_router.runtime_freeze_gate import (
    DEFAULT_REPO_ROOT,
    DEFAULT_ROUTER_BASE_URL,
    _fetch_json,
)

PM2_CONTROL_PLANE_DOCTOR_SCHEMA_VERSION = "step10.39_lite.pm2_control_plane_doctor.v1"
DEFAULT_OUTPUT_PATH = DEFAULT_REPO_ROOT / "state" / "step10.39-lite-pm2-control-plane-doctor.json"
DEFAULT_PM2_HOME = Path("/home/crazy/.pm2")
DEFAULT_PJ_HEALTH_URL = "http://127.0.0.1:7781/api/health"
WATCH_PORTS = (7781, 7791, 9999, 7456, 6388, 8103)
CORE_PORTS = (7781, 7791)
SECRET_FRAGMENTS = ("SECRET_VALUE", "SHOULD_NOT_LEAK", "sk-", "ghp_", "xoxb-")
SECRET_KEY_RE = re.compile(r"(?i)(token|secret|password|api[_-]?key|credential|session|jwt)")
PID_RE = re.compile(r"pid=(\d+)")

Runner = Callable[[list[str]], subprocess.CompletedProcess[str]]
JsonFetcher = Callable[[str], dict[str, Any]]


def build_pm2_control_plane_doctor_report(
    *,
    repo_root: Path = DEFAULT_REPO_ROOT,
    pm2_home: Path = DEFAULT_PM2_HOME,
    output_path: Path = DEFAULT_OUTPUT_PATH,
    router_url: str = DEFAULT_ROUTER_BASE_URL,
    pj_health_url: str = DEFAULT_PJ_HEALTH_URL,
    watch_ports: tuple[int, ...] = WATCH_PORTS,
    write: bool = True,
    runner: Runner | None = None,
    fetch_json: JsonFetcher | None = None,
    now: float | None = None,
) -> dict[str, Any]:
    clock = time.time() if now is None else now
    run = runner or _run
    fetch = fetch_json or _fetch_json
    pm2_pid_file = pm2_home / "pm2.pid"
    dump_path = pm2_home / "dump.pm2"
    dump_backup_path = pm2_home / "dump.pm2.bak"

    ps_rows = _collect_ps(run)
    pm2_cli = _collect_pm2_jlist(run, pm2_home)
    ss_rows = _collect_ss(run)
    daemons = _pm2_daemons(ps_rows)
    listeners = _listener_summary(ss_rows, watch_ports)
    pid_files = _pid_files(pm2_home / "pids")
    dump_summary = _dump_summary(dump_path)
    dump_backup_summary = _dump_summary(dump_backup_path)
    endpoints = _endpoint_health(router_url=router_url, pj_health_url=pj_health_url, fetch=fetch)
    current_pm2_pid = _read_pid_file(pm2_pid_file)
    old_daemon_candidates = [
        row["pid"]
        for row in daemons
        if row["pid"] != current_pm2_pid and _daemon_has_live_app_children(row["pid"], ps_rows)
    ]

    checks = {
        "pm2_daemon_detected": bool(daemons),
        "pm2_cli_readable": pm2_cli["ok"],
        "pm2_pid_file_readable": current_pm2_pid is not None,
        "core_listeners_present": all(
            listeners["by_port"].get(str(port), {}).get("listening") is True for port in CORE_PORTS
        ),
        "router_health_ok": endpoints["router_healthz"].get("ok") is True,
        "router_status_ok": endpoints["router_status"].get("payload", {}).get("router_status")
        == "ok",
        "pj_health_ok": endpoints["pj_health"].get("ok") is True,
        "dump_pm2_readable": dump_summary["readable"],
        "artifact_secret_clean": True,
    }
    failed_checks = [name for name, ok in checks.items() if ok is not True]
    warnings = _warnings(
        daemons=daemons,
        current_pm2_pid=current_pm2_pid,
        old_daemon_candidates=old_daemon_candidates,
        pm2_cli=pm2_cli,
        listeners=listeners,
        dump_summary=dump_summary,
    )
    status = "blocked" if failed_checks else "warn" if warnings else "verified"
    report = {
        "schema_version": PM2_CONTROL_PLANE_DOCTOR_SCHEMA_VERSION,
        "step": "10.39-lite",
        "status": status,
        "generated_at": _iso_utc(clock),
        "ts": clock,
        "mode": "read_only_pm2_control_plane_doctor",
        "output_path": str(output_path),
        "checks": checks,
        "failed_checks": failed_checks,
        "warnings": warnings,
        "pm2_home": str(pm2_home),
        "pm2_pid_file": {"path": str(pm2_pid_file), "pid": current_pm2_pid},
        "daemon_summary": {
            "daemon_count": len(daemons),
            "current_cli_daemon_pid": current_pm2_pid,
            "live_app_daemon_candidates": old_daemon_candidates,
            "daemons": daemons,
        },
        "pm2_cli": pm2_cli,
        "listener_summary": listeners,
        "dump_summary": dump_summary,
        "dump_backup_summary": dump_backup_summary,
        "pid_files": pid_files,
        "endpoint_health": endpoints,
        "risk_assessment": _risk_assessment(
            daemons=daemons,
            current_pm2_pid=current_pm2_pid,
            old_daemon_candidates=old_daemon_candidates,
            pm2_cli=pm2_cli,
            listeners=listeners,
            dump_summary=dump_summary,
        ),
        "recommended_apply_strategy": _recommended_apply_strategy(
            daemons=daemons,
            current_pm2_pid=current_pm2_pid,
            old_daemon_candidates=old_daemon_candidates,
            pm2_cli=pm2_cli,
            listeners=listeners,
        ),
        "rollback_plan": _rollback_plan(
            pm2_home=pm2_home,
            dump_path=dump_path,
            listeners=listeners,
        ),
        "artifact_secret_clean": True,
    }
    report["artifact_secret_clean"] = _artifact_secret_clean(report)
    if not report["artifact_secret_clean"]:
        report["checks"]["artifact_secret_clean"] = False
        if "artifact_secret_clean" not in report["failed_checks"]:
            report["failed_checks"].append("artifact_secret_clean")
        report["status"] = "blocked"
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
    runner: Runner | None = None,
    fetch_json: JsonFetcher | None = None,
) -> int:
    parser = argparse.ArgumentParser(prog="pm2_control_plane_doctor")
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
    try:
        report = build_pm2_control_plane_doctor_report(
            repo_root=repo_root,
            pm2_home=Path(args.pm2_home),
            output_path=output_path,
            router_url=args.router_url,
            pj_health_url=args.pj_health_url,
            write=not args.dry_run,
            runner=runner,
            fetch_json=fetch_json,
        )
    except Exception as exc:
        payload = {
            "schema_version": PM2_CONTROL_PLANE_DOCTOR_SCHEMA_VERSION,
            "step": "10.39-lite",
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


def _run(cmd: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, check=False, text=True, capture_output=True)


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
        "cmd": _safe_cmd(parts[8]),
    }


def _collect_pm2_jlist(run: Runner, pm2_home: Path = DEFAULT_PM2_HOME) -> dict[str, Any]:
    snapshot = collect_pm2_safe_snapshot(pm2_home=pm2_home, runner=run)
    return {
        "ok": snapshot["ok"],
        "error": snapshot["error"],
        "visible_app_count": snapshot["visible_app_count"],
        "visible_app_names": snapshot["visible_app_names"],
        "apps": snapshot["apps"],
        "safe_to_call_pm2": snapshot["safe_to_call_pm2"],
        "skip_reason": snapshot["skip_reason"],
        "daemon_count": snapshot["daemon_count"],
        "daemon_pids": snapshot["daemon_pids"],
        "pm2_pid_file_pid": snapshot["pm2_pid_file_pid"],
        "source": snapshot["source"],
    }


def _sanitize_pm2_row(item: dict[str, Any]) -> dict[str, Any]:
    env = item.get("pm2_env") if isinstance(item.get("pm2_env"), dict) else {}
    return {
        "name": _safe_string(item.get("name") or env.get("name")),
        "pid": _int_or_none(item.get("pid")),
        "status": _safe_string(env.get("status")),
        "pm_id": _int_or_none(item.get("pm_id") or env.get("pm_id")),
        "pm_cwd": _safe_path(env.get("pm_cwd") or env.get("cwd")),
        "pm_exec_path": _safe_path(env.get("pm_exec_path")),
        "exec_interpreter": _safe_string(env.get("exec_interpreter")),
        "args": _safe_args(env.get("args")),
        "pm_pid_path": _safe_path(env.get("pm_pid_path")),
        "restart_time": _int_or_none(env.get("restart_time")),
        "created_at": _int_or_none(env.get("created_at")),
    }


def _collect_ss(run: Runner) -> list[dict[str, Any]]:
    proc = run(["ss", "-ltnp"])
    if proc.returncode != 0:
        return []
    rows = []
    for line in proc.stdout.splitlines()[1:]:
        row = _parse_ss_line(line)
        if row:
            rows.append(row)
    return rows


def _parse_ss_line(line: str) -> dict[str, Any] | None:
    parts = line.split()
    if len(parts) < 4 or parts[0] != "LISTEN":
        return None
    local_address = parts[3]
    try:
        port = int(local_address.rsplit(":", 1)[1])
    except (IndexError, ValueError):
        return None
    process = " ".join(parts[5:]) if len(parts) > 5 else ""
    pids = [int(match) for match in PID_RE.findall(process)]
    return {
        "port": port,
        "local_address": local_address,
        "pids": pids,
        "process": _safe_cmd(process) if process else None,
    }


def _pm2_daemons(ps_rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    daemons = []
    for row in ps_rows:
        if "PM2 v" not in row["cmd"] or "God Daemon" not in row["cmd"]:
            continue
        daemons.append(
            {
                "pid": row["pid"],
                "ppid": row["ppid"],
                "elapsed": row["elapsed"],
                "started": row["started"],
                "cmd": row["cmd"],
            }
        )
    return sorted(daemons, key=lambda item: item["pid"])


def _listener_summary(
    ss_rows: list[dict[str, Any]],
    watch_ports: tuple[int, ...],
) -> dict[str, Any]:
    by_port: dict[str, dict[str, Any]] = {}
    for port in watch_ports:
        matches = [row for row in ss_rows if row["port"] == port]
        by_port[str(port)] = {
            "port": port,
            "listening": bool(matches),
            "pids": sorted({pid for row in matches for pid in row["pids"]}),
            "processes": [row["process"] for row in matches if row.get("process")],
        }
    return {
        "watch_ports": list(watch_ports),
        "core_ports": list(CORE_PORTS),
        "by_port": by_port,
    }


def _pid_files(pid_dir: Path) -> list[dict[str, Any]]:
    if not pid_dir.exists():
        return []
    rows = []
    for path in sorted(pid_dir.glob("*.pid")):
        rows.append(
            {
                "name": path.name,
                "path": str(path),
                "pid": _read_pid_file(path),
                "size": _file_size(path),
                "mtime": _mtime(path),
            }
        )
    return rows


def _dump_summary(path: Path) -> dict[str, Any]:
    mode = _file_mode(path)
    row: dict[str, Any] = {
        "path": str(path),
        "present": path.exists(),
        "mode": mode,
        "permission_hardened": _permission_hardened(mode),
        "readable": False,
        "app_count": 0,
        "apps": [],
        "secret_patterns_detected": False,
        "error": None,
    }
    if not path.exists():
        return row
    try:
        text = path.read_text(encoding="utf-8")
        row["secret_patterns_detected"] = _contains_secret_fragment(text)
        payload = json.loads(text)
    except Exception as exc:
        row["error"] = _exception_summary(exc)
        return row
    apps = [_sanitize_dump_row(item) for item in payload if isinstance(item, dict)]
    row.update({"readable": True, "app_count": len(apps), "apps": apps})
    return row


def _sanitize_dump_row(item: dict[str, Any]) -> dict[str, Any]:
    return {
        "name": _safe_string(item.get("name")),
        "pm_cwd": _safe_path(item.get("pm_cwd") or item.get("cwd")),
        "pm_exec_path": _safe_path(item.get("pm_exec_path")),
        "exec_interpreter": _safe_string(item.get("exec_interpreter")),
        "args": _safe_args(item.get("args")),
        "pm_pid_path": _safe_path(item.get("pm_pid_path")),
        "status": _safe_string(item.get("status")),
        "restart_time": _int_or_none(item.get("restart_time")),
        "created_at": _int_or_none(item.get("created_at")),
    }


def _endpoint_health(*, router_url: str, pj_health_url: str, fetch: JsonFetcher) -> dict[str, Any]:
    return {
        "pj_health": _safe_fetch(fetch, pj_health_url),
        "router_healthz": _safe_fetch(fetch, f"{router_url}/healthz"),
        "router_status": _safe_fetch(fetch, f"{router_url}/status"),
    }


def _safe_fetch(fetch: JsonFetcher, url: str) -> dict[str, Any]:
    try:
        return {"ok": True, "payload": _sanitize_payload(fetch(url)), "error": None}
    except Exception as exc:
        return {"ok": False, "payload": {}, "error": _safe_error(_exception_summary(exc))}


def _sanitize_payload(payload: Any) -> Any:
    if isinstance(payload, dict):
        clean = {}
        for key, value in payload.items():
            if SECRET_KEY_RE.search(str(key)):
                clean[str(key)] = "<redacted>"
            else:
                clean[str(key)] = _sanitize_payload(value)
        return clean
    if isinstance(payload, list):
        return [_sanitize_payload(item) for item in payload]
    if isinstance(payload, str):
        return _redact_secret_text(payload)
    return payload


def _daemon_has_live_app_children(pid: int, ps_rows: list[dict[str, Any]]) -> bool:
    interesting = (
        "lazy-mcp-router-http",
        "uvicorn app.server",
        "next-server",
        "cloudflared",
        "http.server",
        "localdeep",
        "open-design",
    )
    return any(
        row["ppid"] == pid and any(token in row["cmd"] for token in interesting) for row in ps_rows
    )


def _warnings(
    *,
    daemons: list[dict[str, Any]],
    current_pm2_pid: int | None,
    old_daemon_candidates: list[int],
    pm2_cli: dict[str, Any],
    listeners: dict[str, Any],
    dump_summary: dict[str, Any],
) -> list[str]:
    warnings: list[str] = []
    if len(daemons) > 1:
        warnings.append("pm2_daemon_split_brain")
    if current_pm2_pid and old_daemon_candidates and current_pm2_pid not in old_daemon_candidates:
        warnings.append("pm2_cli_points_to_non_owner_daemon")
    if pm2_cli.get("safe_to_call_pm2") is False:
        warnings.append("pm2_jlist_skipped_unsafe_control_plane")
    if pm2_cli.get("visible_app_names") == ["pm2-logrotate"]:
        warnings.append("pm2_cli_only_sees_logrotate")
    for port in CORE_PORTS:
        row = listeners["by_port"].get(str(port), {})
        if row.get("listening") is True and not row.get("pids"):
            warnings.append(f"port_{port}_listener_pid_unknown")
    if dump_summary.get("secret_patterns_detected") and not dump_summary.get("permission_hardened"):
        warnings.append("dump_pm2_contains_secret_patterns_sanitized")
    return warnings


def _risk_assessment(
    *,
    daemons: list[dict[str, Any]],
    current_pm2_pid: int | None,
    old_daemon_candidates: list[int],
    pm2_cli: dict[str, Any],
    listeners: dict[str, Any],
    dump_summary: dict[str, Any],
) -> dict[str, Any]:
    return {
        "runtime_outage": "low" if _core_listeners_ok(listeners) else "high",
        "control_plane_risk": "high" if len(daemons) > 1 else "low",
        "secret_reporting_risk": _secret_reporting_risk(dump_summary),
        "pm2_cli_can_control_core_apps": bool(
            {"cc-pj-monitor", "lazy-mcp-router-http"} & set(pm2_cli.get("visible_app_names", []))
        ),
        "current_cli_daemon_pid": current_pm2_pid,
        "live_app_daemon_candidates": old_daemon_candidates,
        "summary": _risk_summary(daemons, current_pm2_pid, old_daemon_candidates, listeners),
    }


def _risk_summary(
    daemons: list[dict[str, Any]],
    current_pm2_pid: int | None,
    old_daemon_candidates: list[int],
    listeners: dict[str, Any],
) -> str:
    if len(daemons) > 1 and old_daemon_candidates and current_pm2_pid not in old_daemon_candidates:
        return (
            "PM2 CLI points at a newer daemon while core listeners are owned "
            "by apps under an older daemon."
        )
    if not _core_listeners_ok(listeners):
        return "One or more core listeners are missing."
    return "PM2 control plane and core listeners appear aligned."


def _recommended_apply_strategy(
    *,
    daemons: list[dict[str, Any]],
    current_pm2_pid: int | None,
    old_daemon_candidates: list[int],
    pm2_cli: dict[str, Any],
    listeners: dict[str, Any],
) -> dict[str, Any]:
    if len(daemons) > 1:
        strategy = "controlled_full_pm2_replacement"
        reason = "multiple PM2 daemons share PM2_HOME; target-only repair risks orphaning live apps"
    elif not _core_listeners_ok(listeners):
        strategy = "restore_core_apps_from_dump"
        reason = "core listener missing"
    elif not pm2_cli.get("ok"):
        strategy = "repair_pm2_cli_visibility"
        reason = "PM2 CLI cannot read process list"
    else:
        strategy = "freeze"
        reason = "no PM2 control-plane split detected"
    return {
        "strategy": strategy,
        "reason": reason,
        "execute_now": False,
        "requires_explicit_approval": strategy != "freeze",
        "do_not_run_in_dry_run": [
            "kill",
            "pm2 kill",
            "pm2 resurrect",
            "pm2 save",
            "pm2 restart",
            "pm2 reload",
        ],
        "future_apply_outline": [
            "take timestamped dump.pm2 backup",
            "record live listener and endpoint health",
            "stop duplicate PM2 daemon only after backup and service window",
            "restore apps from sanitized-reviewed dump",
            "verify 7781/7791 endpoints and PM2 jlist alignment",
            "run mcp_change_doctor and stability seal",
        ],
        "current_cli_daemon_pid": current_pm2_pid,
        "live_app_daemon_candidates": old_daemon_candidates,
    }


def _rollback_plan(*, pm2_home: Path, dump_path: Path, listeners: dict[str, Any]) -> dict[str, Any]:
    timestamp = time.strftime("%Y%m%d-%H%M%S", time.gmtime())
    return {
        "backup_source": str(dump_path),
        "suggested_preflight_backup": str(
            pm2_home / f"dump.pm2.step10.39-lite-preflight-{timestamp}"
        ),
        "existing_backup": str(pm2_home / "dump.pm2.bak"),
        "live_listener_anchor": {
            port: listeners["by_port"].get(str(port), {}) for port in map(str, CORE_PORTS)
        },
        "rollback_apply_outline": [
            "restore selected dump.pm2 backup",
            "run pm2 resurrect only during approved apply window",
            "verify PJ health, router health, and pm2 jlist alignment",
        ],
    }


def _core_listeners_ok(listeners: dict[str, Any]) -> bool:
    return all(
        listeners["by_port"].get(str(port), {}).get("listening") is True for port in CORE_PORTS
    )


def _read_pid_file(path: Path) -> int | None:
    try:
        text = path.read_text(encoding="utf-8").strip()
        return int(text) if text else None
    except Exception:
        return None


def _file_size(path: Path) -> int | None:
    try:
        return path.stat().st_size
    except Exception:
        return None


def _file_mode(path: Path) -> str | None:
    try:
        return f"{path.stat().st_mode & 0o777:03o}"
    except Exception:
        return None


def _permission_hardened(mode: str | None) -> bool:
    if mode is None:
        return False
    try:
        return (int(mode, 8) & 0o077) == 0
    except ValueError:
        return False


def _secret_reporting_risk(dump_summary: dict[str, Any]) -> str:
    if not dump_summary.get("secret_patterns_detected"):
        return "low"
    return "accepted_hardened" if dump_summary.get("permission_hardened") else "high"


def _mtime(path: Path) -> float | None:
    try:
        return path.stat().st_mtime
    except Exception:
        return None


def _safe_args(value: Any) -> list[str] | None:
    if value is None:
        return None
    values = value if isinstance(value, list) else [value]
    out = []
    previous_secret_key = False
    for item in values:
        text = _safe_string(item)
        if previous_secret_key:
            out.append("<redacted>")
            previous_secret_key = False
            continue
        out.append(_safe_arg(text))
        previous_secret_key = text.startswith("-") and SECRET_KEY_RE.search(text) is not None
    return out


def _safe_arg(value: str) -> str:
    if SECRET_KEY_RE.search(value) and ("=" in value or ":" in value):
        return re.sub(r"([=:]).*", r"\1<redacted>", value, count=1)
    return _redact_secret_text(value)


def _safe_path(value: Any) -> str:
    return _redact_secret_text(_safe_string(value))


def _safe_cmd(value: str) -> str:
    return _redact_secret_text(value)


def _safe_string(value: Any) -> str:
    if value is None:
        return ""
    return str(value)


def _safe_error(value: str) -> str:
    return _redact_secret_text(value.strip())[:240]


def _int_or_none(value: Any) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _contains_secret_fragment(text: str) -> bool:
    return any(fragment in text for fragment in SECRET_FRAGMENTS)


def _redact_secret_text(text: str) -> str:
    redacted = text
    for fragment in SECRET_FRAGMENTS:
        redacted = redacted.replace(fragment, "<redacted>")
    redacted = re.sub(r"(?i)(token|secret|password|api[_-]?key)=\S+", r"\1=<redacted>", redacted)
    return redacted


def _artifact_secret_clean(report: dict[str, Any]) -> bool:
    return not _contains_secret_fragment(json.dumps(report, ensure_ascii=False, sort_keys=True))


def _iso_utc(ts: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))


if __name__ == "__main__":
    raise SystemExit(main())
