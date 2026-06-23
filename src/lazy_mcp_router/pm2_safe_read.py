from __future__ import annotations

import json
import os
import re
import subprocess
from collections.abc import Callable
from pathlib import Path
from typing import Any

from lazy_mcp_router.redaction import redact_text

DEFAULT_PM2_HOME = Path("/home/crazy/.pm2")
PM2_DAEMON_MARKERS = ("PM2 v", "God Daemon")
PID_RE = re.compile(r"pid=(\d+)")

Runner = Callable[[list[str]], subprocess.CompletedProcess[str]]


def collect_pm2_safe_snapshot(
    *,
    pm2_home: Path = DEFAULT_PM2_HOME,
    runner: Runner | None = None,
) -> dict[str, Any]:
    run = runner or (lambda cmd: _run(cmd, pm2_home))
    ps_rows = _collect_ps(run)
    daemons = _pm2_daemons(ps_rows)
    pid_file_pid = _read_pid_file(pm2_home / "pm2.pid")
    socket_summary = _collect_socket_summary(run, pm2_home)
    preflight = _preflight(
        daemons=daemons,
        pid_file_pid=pid_file_pid,
        socket_summary=socket_summary,
    )
    base = {
        "ok": False,
        "error": None,
        "items": [],
        "apps": [],
        "visible_app_count": 0,
        "visible_app_names": [],
        "safe_to_call_pm2": preflight["safe_to_call_pm2"],
        "skip_reason": preflight["skip_reason"],
        "daemon_count": len(daemons),
        "daemon_pids": [row["pid"] for row in daemons],
        "daemons": daemons,
        "pm2_pid_file_pid": pid_file_pid,
        "socket_summary": socket_summary,
        "source": "safe_preflight",
    }
    if not preflight["safe_to_call_pm2"]:
        base["error"] = preflight["skip_reason"]
        return base

    proc = run(["pm2", "jlist"])
    if proc.returncode != 0:
        base["error"] = _safe_error(proc.stderr or proc.stdout or "pm2_jlist_failed")
        base["source"] = "pm2_jlist"
        return base
    stdout = (proc.stdout or "").lstrip()
    if stdout.startswith("[PM2]") or (stdout and not stdout.startswith("[")):
        base["error"] = "pm2_jlist_non_json_stdout"
        base["source"] = "pm2_jlist"
        return base
    try:
        payload = json.loads(stdout or "[]")
    except Exception as exc:
        base["error"] = _exception_summary(exc)
        base["source"] = "pm2_jlist"
        return base
    rows = [_sanitize_pm2_row(item) for item in payload if isinstance(item, dict)]
    return {
        **base,
        "ok": True,
        "error": None,
        "items": rows,
        "apps": rows,
        "visible_app_count": len(rows),
        "visible_app_names": sorted(row["name"] for row in rows if row.get("name")),
        "source": "pm2_jlist",
    }


def sanitized_pm2_rows(*, pm2_home: Path = DEFAULT_PM2_HOME) -> list[dict[str, Any]]:
    snapshot = collect_pm2_safe_snapshot(pm2_home=pm2_home)
    if not snapshot["ok"]:
        reason = snapshot.get("skip_reason") or snapshot.get("error") or "pm2_safe_read_failed"
        raise RuntimeError(f"pm2_safe_read_failed:{reason}")
    return snapshot["items"]


def _run(cmd: list[str], pm2_home: Path) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env["PM2_HOME"] = str(pm2_home)
    return subprocess.run(
        cmd,
        check=False,
        text=True,
        capture_output=True,
        stdin=subprocess.DEVNULL,
        env=env,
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


def _pm2_daemons(ps_rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    daemons = [
        row for row in ps_rows if all(marker in row.get("cmd", "") for marker in PM2_DAEMON_MARKERS)
    ]
    return sorted(daemons, key=lambda item: item["pid"])


def _collect_socket_summary(run: Runner, pm2_home: Path) -> dict[str, Any]:
    proc = run(["ss", "-xlpn"])
    if proc.returncode != 0:
        return {"checked": False, "error": _safe_error(proc.stderr or proc.stdout), "owners": []}
    owners: list[dict[str, Any]] = []
    socket_names = (str(pm2_home / "rpc.sock"), str(pm2_home / "pub.sock"))
    for line in proc.stdout.splitlines()[1:]:
        if not any(name in line for name in socket_names):
            continue
        owners.append(
            {
                "path": next(name for name in socket_names if name in line),
                "pids": sorted({int(match) for match in PID_RE.findall(line)}),
            }
        )
    return {"checked": True, "error": None, "owners": owners}


def _preflight(
    *,
    daemons: list[dict[str, Any]],
    pid_file_pid: int | None,
    socket_summary: dict[str, Any],
) -> dict[str, Any]:
    if len(daemons) != 1:
        return {"safe_to_call_pm2": False, "skip_reason": f"pm2_daemon_count_{len(daemons)}"}
    daemon_pid = daemons[0]["pid"]
    if pid_file_pid is None:
        return {"safe_to_call_pm2": False, "skip_reason": "pm2_pid_file_missing"}
    if pid_file_pid != daemon_pid:
        return {"safe_to_call_pm2": False, "skip_reason": "pm2_pid_file_mismatch"}
    if socket_summary.get("checked"):
        owner_pids = {
            pid for owner in socket_summary.get("owners", []) for pid in owner.get("pids", [])
        }
        if owner_pids and owner_pids != {daemon_pid}:
            return {"safe_to_call_pm2": False, "skip_reason": "pm2_socket_owner_mismatch"}
    return {"safe_to_call_pm2": True, "skip_reason": None}


def _sanitize_pm2_row(item: dict[str, Any]) -> dict[str, Any]:
    env = item.get("pm2_env") if isinstance(item.get("pm2_env"), dict) else {}
    monit = item.get("monit") if isinstance(item.get("monit"), dict) else {}
    cwd = _safe_path(env.get("pm_cwd") or env.get("cwd"))
    exec_path = _safe_path(env.get("pm_exec_path"))
    interpreter = _safe_string(env.get("exec_interpreter"))
    return {
        "name": _safe_string(item.get("name") or env.get("name")),
        "pid": _int_or_none(item.get("pid")),
        "status": _safe_string(env.get("status")),
        "pm_id": _int_or_none(item.get("pm_id") or env.get("pm_id")),
        "restart_time": _int_or_none(env.get("restart_time")),
        "memory_mb": round(float(monit.get("memory", 0) or 0) / 1024 / 1024, 1),
        "cpu": monit.get("cpu"),
        "cwd": cwd,
        "exec_path": exec_path,
        "interpreter": interpreter,
        "pm_cwd": cwd,
        "pm_exec_path": exec_path,
        "exec_interpreter": interpreter,
        "args": _safe_args(env.get("args")),
        "pm_pid_path": _safe_path(env.get("pm_pid_path")),
        "created_at": _int_or_none(env.get("created_at")),
    }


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
        out.append(redact_text(text))
        previous_secret_key = text.startswith("-") and _looks_secret_key(text)
    return out


def _looks_secret_key(value: str) -> bool:
    lowered = value.lower()
    return any(token in lowered for token in ("token", "secret", "password", "api-key", "api_key"))


def _safe_path(value: Any) -> str:
    return redact_text(_safe_string(value))


def _safe_string(value: Any) -> str:
    if value is None:
        return ""
    return redact_text(str(value))


def _safe_error(value: str) -> str:
    return redact_text(value.strip())[:240]


def _exception_summary(exc: Exception) -> str:
    text = str(exc).strip() or type(exc).__name__
    return _safe_error(f"{type(exc).__name__}: {text}")


def _int_or_none(value: Any) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _read_pid_file(path: Path) -> int | None:
    try:
        text = path.read_text(encoding="utf-8").strip()
        return int(text) if text else None
    except Exception:
        return None
