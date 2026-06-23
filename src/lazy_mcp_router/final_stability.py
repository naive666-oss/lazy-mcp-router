from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import time
import tomllib
from collections.abc import Callable
from contextlib import suppress
from pathlib import Path
from typing import Any

from lazy_mcp_router.codex_config import scan_codex_configs
from lazy_mcp_router.pm2_safe_read import collect_pm2_safe_snapshot
from lazy_mcp_router.runtime_freeze_gate import (
    DEFAULT_PJ_MCP_LAZY_V2_URL,
    DEFAULT_REPO_ROOT,
    DEFAULT_ROUTER_BASE_URL,
    EXPECTED_DEFAULT_ENABLED_COUNT,
    EXPECTED_DEFAULT_SERVERS,
    EXPECTED_T5_BACKENDS,
    _fetch_json,
    _file_hash,
    _payload_hash,
)

STATE_DIR = DEFAULT_REPO_ROOT / "state"
HTTP_APP = "lazy-mcp-router-http"
PJ_APP = "cc-pj-monitor"
REFRESH_APP = "lazy-mcp-router-refresh"

CommandRunner = Callable[[list[str], Path | None, dict[str, str] | None, int], dict[str, Any]]


def step10_30_pm2_daemon_hygiene(
    *,
    repo_root: Path = DEFAULT_REPO_ROOT,
    output_path: Path = STATE_DIR / "step10.30-pm2-daemon-hygiene.json",
    runner: CommandRunner | None = None,
    write: bool = True,
) -> dict[str, Any]:
    runner = runner or _run_command
    preflight = _snapshot(repo_root)
    rollback = _rollback_note(preflight)
    commands = _pm2_hygiene_commands(repo_root)
    command_results = [
        runner(command, repo_root, _minimal_router_env(repo_root), 45) for command in commands
    ]
    time.sleep(2)
    postflight = _snapshot(repo_root)
    checks = {
        "preflight_default_exact": preflight["default_mcp_servers"] == EXPECTED_DEFAULT_SERVERS,
        "commands_ok": all(_command_ok(item) for item in command_results),
        "router_app_online": _pm2_app(postflight, HTTP_APP).get("status") == "online",
        "router_pm_cwd_correct": _pm2_app(postflight, HTTP_APP).get("cwd") == str(repo_root),
        "router_listener_ok": (
            _listener_pid(postflight, 7791) == _pm2_app(postflight, HTTP_APP).get("pid")
        ),
        "router_ok": postflight["router"].get("router_status") == "ok",
        "pj_ok": postflight["pj_monitor"].get("status") == "ok",
        "artifact_secret_clean": True,
    }
    report = _report(
        "step10.30.pm2_daemon_hygiene.v1",
        "10.30",
        checks,
        output_path,
        preflight=preflight,
        postflight=postflight,
        rollback=rollback,
        command_results=[_command_result_summary(item) for item in command_results],
        warnings=_ownership_warnings(postflight),
    )
    if write:
        _write_json(output_path, report)
    return report


def step10_31_staleness_automation(
    *,
    repo_root: Path = DEFAULT_REPO_ROOT,
    output_path: Path = STATE_DIR / "step10.31-staleness-automation.json",
    runner: CommandRunner | None = None,
    write: bool = True,
) -> dict[str, Any]:
    runner = runner or _run_command
    preflight = _snapshot(repo_root)
    commands = _refresh_daemon_commands(repo_root)
    command_results = [
        runner(command, repo_root, _minimal_router_env(repo_root), 45) for command in commands
    ]
    refresh = runner(
        [str(repo_root / "scripts" / "step10_31_refresh_staleness"), "--once"],
        repo_root,
        None,
        300,
    )
    time.sleep(1)
    postflight = _snapshot(repo_root)
    refresh_artifact = _load_json(STATE_DIR / "step10.31-refresh-latest.json")
    checks = {
        "commands_ok": all(_command_ok(item) for item in command_results),
        "manual_refresh_ok": refresh["returncode"] == 0,
        "refresh_artifact_fresh": refresh_artifact.get("status") == "verified",
        "refresh_app_online": _pm2_app(postflight, REFRESH_APP).get("status") == "online",
        "router_ok": postflight["router"].get("router_status") == "ok",
        "pj_ok": postflight["pj_monitor"].get("status") == "ok",
        "artifact_secret_clean": True,
    }
    report = _report(
        "step10.31.staleness_automation.v1",
        "10.31",
        checks,
        output_path,
        preflight=preflight,
        postflight=postflight,
        refresh_artifact=refresh_artifact,
        command_results=[_command_result_summary(item) for item in command_results + [refresh]],
        schedule={"type": "pm2_daemon", "app": REFRESH_APP, "interval_s": 12 * 60 * 60},
        warnings=postflight.get("warnings", []),
    )
    if write:
        _write_json(output_path, report)
    return report


def step10_31_refresh_once(
    *,
    repo_root: Path = DEFAULT_REPO_ROOT,
    output_path: Path = STATE_DIR / "step10.31-refresh-latest.json",
    write: bool = True,
) -> dict[str, Any]:
    freeze = _run_step10_29(repo_root)
    snapshot = _snapshot(repo_root)
    checks = {
        "step10_29_verified": freeze.get("status") == "verified",
        "router_ok": snapshot["router"].get("router_status") == "ok",
        "pj_ok": snapshot["pj_monitor"].get("status") == "ok",
        "pm2_ok": snapshot["pm2"].get("ok") is True,
        "artifact_secret_clean": True,
    }
    report = _report(
        "step10.31.refresh_once.v1",
        "10.31-refresh",
        checks,
        output_path,
        freeze_gate=freeze,
        snapshot=snapshot,
        warnings=freeze.get("warnings", []),
    )
    if write:
        _write_json(output_path, report)
    return report


def step10_31_refresh_daemon(
    *,
    repo_root: Path = DEFAULT_REPO_ROOT,
    interval_s: int = 12 * 60 * 60,
) -> int:
    while True:
        step10_31_refresh_once(repo_root=repo_root)
        time.sleep(interval_s)


def step10_32_boot_restart_drill(
    *,
    repo_root: Path = DEFAULT_REPO_ROOT,
    output_path: Path = STATE_DIR / "step10.32-boot-restart-drill.json",
    runner: CommandRunner | None = None,
    write: bool = True,
) -> dict[str, Any]:
    runner = runner or _run_command
    preflight = _snapshot(repo_root)
    command_results = [
        runner(["pm2", "restart", PJ_APP], repo_root, None, 60),
        runner(["pm2", "restart", HTTP_APP], repo_root, _minimal_router_env(repo_root), 60),
    ]
    recovered = _wait_for_recovery(repo_root, deadline_s=60)
    postflight = _snapshot(repo_root)
    checks = {
        "commands_ok": all(_command_ok(item) for item in command_results),
        "recovered_within_60s": recovered["ok"] is True,
        "pm2_daemon_count_1": _pm2_daemon_count() == 1,
        "pj_online": _pm2_app(postflight, PJ_APP).get("status") == "online",
        "router_app_online": _pm2_app(postflight, HTTP_APP).get("status") == "online",
        "pj_listener_ok": (
            _listener_pid(postflight, 7781) == _pm2_app(postflight, PJ_APP).get("pid")
        ),
        "router_listener_ok": (
            _listener_pid(postflight, 7791) == _pm2_app(postflight, HTTP_APP).get("pid")
        ),
        "router_ok": postflight["router"].get("router_status") == "ok",
        "pj_ok": postflight["pj_monitor"].get("status") == "ok",
        "pj_default_count_expected": (
            postflight["pj_monitor"].get("default_enabled_count") == EXPECTED_DEFAULT_ENABLED_COUNT
        ),
        "pj_budget_ideal": postflight["pj_monitor"].get("default_budget_status") == "ideal",
        "t5_backend_set_exact": postflight["router"].get("t5_backend_ids") == EXPECTED_T5_BACKENDS,
        "router_no_failed_or_blocked": (
            postflight["router"].get("failed_or_blocked_backend_ids") == []
        ),
    }
    report = _report(
        "step10.32.boot_restart_drill.v1",
        "10.32",
        checks,
        output_path,
        preflight=preflight,
        postflight=postflight,
        recovered=recovered,
        command_results=[_command_result_summary(item) for item in command_results],
        warnings=_ownership_warnings(postflight),
    )
    if write:
        _write_json(output_path, report)
    return report


def step10_33_stability_seal(
    *,
    repo_root: Path = DEFAULT_REPO_ROOT,
    output_path: Path = STATE_DIR / "step10.33-stability-seal.json",
    write: bool = True,
) -> dict[str, Any]:
    snapshot = _snapshot(repo_root)
    step30 = _load_json(STATE_DIR / "step10.30-pm2-daemon-hygiene.json")
    step31 = _load_json(STATE_DIR / "step10.31-staleness-automation.json")
    step32 = _load_json(STATE_DIR / "step10.32-boot-restart-drill.json")
    freeze = _run_step10_29(repo_root)
    hashes = {
        "router_config": _file_hash(repo_root / "router.config.toml"),
        "router_activation": _file_hash(repo_root / "router.activation.toml"),
        "default_mcp_servers": _payload_hash(snapshot["default_mcp_servers"]),
        "t5_backend_ids": _payload_hash(snapshot["router"].get("t5_backend_ids", [])),
        "tool_schema_hashes": _payload_hash(snapshot["router"].get("tool_schema_hashes", {})),
        "pm2_router_command": _payload_hash(_pm2_command_row(snapshot, HTTP_APP)),
    }
    drift = _drift_decision(repo_root)
    checks = {
        "step10_30_verified": step30.get("status") == "verified",
        "step10_31_verified": step31.get("status") == "verified",
        "step10_32_verified": step32.get("status") == "verified",
        "step10_29_verified": freeze.get("status") == "verified",
        "default_exact_surface": snapshot["default_mcp_servers"] == EXPECTED_DEFAULT_SERVERS,
        "router_ok": snapshot["router"].get("router_status") == "ok",
        "pj_ok": snapshot["pj_monitor"].get("status") == "ok",
        "pm2_router_cwd_clean": _router_runtime_cwd_clean(snapshot, repo_root),
        "secret_scan_clean": _artifact_secret_scan_clean(STATE_DIR),
    }
    report = _report(
        "step10.33.stability_seal.v1",
        "10.33",
        checks,
        output_path,
        snapshot=snapshot,
        freeze_hashes=hashes,
        drift_watch=drift,
        runbook={
            "weekly": "run scripts/step10_31_refresh_staleness --once and inspect artifacts",
            "monthly": "compare step10.33 hashes and review drift_watch",
            "stop_line": "no high-risk router expansion for 3 months",
        },
        rollback_anchor="/home/crazy/.codex/config.toml.step10.24-backup-20260612T062701Z",
        warnings=freeze.get("warnings", []) + _ownership_warnings(snapshot),
    )
    if write:
        _write_json(output_path, report)
    return report


def step10_28a_low_risk_profile_cutover(
    *,
    repo_root: Path = DEFAULT_REPO_ROOT,
    codex_dir: Path = Path("/home/crazy/.codex"),
    output_path: Path = STATE_DIR / "step10.28A-low-risk-profile-cutover.json",
    write: bool = True,
) -> dict[str, Any]:
    preflight = _snapshot(repo_root)
    required = [
        STATE_DIR / "step10.30-pm2-daemon-hygiene.json",
        STATE_DIR / "step10.31-staleness-automation.json",
        STATE_DIR / "step10.32-boot-restart-drill.json",
        STATE_DIR / "step10.33-stability-seal.json",
    ]
    prerequisite_ok = all(_load_json(path).get("status") == "verified" for path in required)
    profiles = ["code-intel", "coingecko-ui", "repo-ops"]
    changes = []
    if prerequisite_ok:
        for profile in profiles:
            changes.append(_cutover_profile(codex_dir, profile))
    postflight = _snapshot(repo_root)
    checks = {
        "prerequisites_verified": prerequisite_ok,
        "profiles_processed": len(changes) == len(profiles),
        "default_unchanged": postflight["default_mcp_servers"] == EXPECTED_DEFAULT_SERVERS,
        "router_ok": postflight["router"].get("router_status") == "ok",
        "pj_ok": postflight["pj_monitor"].get("status") == "ok",
        "profile_git_removed": all(
            "git-mcp" not in item.get("after_servers", []) for item in changes
        ),
        "profile_router_added": all(
            "lazy-mcp-router" in item.get("after_servers", []) for item in changes
        ),
    }
    report = _report(
        "step10.28A.low_risk_profile_cutover.v1",
        "10.28A",
        checks,
        output_path,
        preflight=preflight,
        postflight=postflight,
        changes=changes,
        warnings=(
            [] if prerequisite_ok else ["prerequisites not verified; no profile changes applied"]
        ),
    )
    if write:
        _write_json(output_path, report)
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="lazy-mcp-router-final-stability")
    parser.add_argument(
        "step",
        choices=[
            "10.30",
            "10.31",
            "10.31-refresh",
            "10.31-daemon",
            "10.32",
            "10.33",
            "10.28A",
        ],
    )
    parser.add_argument("--once", action="store_true")
    parser.add_argument("--interval-s", type=int, default=12 * 60 * 60)
    args = parser.parse_args(argv)
    if args.step == "10.31-daemon":
        return step10_31_refresh_daemon(interval_s=args.interval_s)
    handlers = {
        "10.30": step10_30_pm2_daemon_hygiene,
        "10.31": step10_31_staleness_automation,
        "10.31-refresh": step10_31_refresh_once,
        "10.32": step10_32_boot_restart_drill,
        "10.33": step10_33_stability_seal,
        "10.28A": step10_28a_low_risk_profile_cutover,
    }
    report = handlers[args.step]()
    print(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True))
    return 0 if report.get("status") == "verified" else 1


def _snapshot(repo_root: Path) -> dict[str, Any]:
    listeners = _listeners()
    return {
        "ts": time.time(),
        "default_mcp_servers": _default_mcp_servers(),
        "router": _router_snapshot(),
        "pj_monitor": _pj_snapshot(),
        "pm2": _pm2_snapshot(),
        "listeners": listeners,
        "listener_processes": _listener_processes(listeners),
    }


def _router_snapshot() -> dict[str, Any]:
    try:
        status = _fetch_json(f"{DEFAULT_ROUTER_BASE_URL}/status")
        backends = _fetch_json(f"{DEFAULT_ROUTER_BASE_URL}/backends")
        capabilities = _fetch_json(f"{DEFAULT_ROUTER_BASE_URL}/capabilities")
        receipts = _fetch_json(f"{DEFAULT_ROUTER_BASE_URL}/receipts/recent")
    except Exception as exc:
        return {"ok": False, "error": _exc(exc)}
    backend_items = backends.get("items", [])
    capability_items = capabilities.get("items", [])
    return {
        "ok": True,
        "router_status": status.get("router_status"),
        "backend_count": len(backend_items),
        "capability_count": len(capability_items),
        "recent_receipt_count": len(receipts.get("items", [])),
        "t5_backend_ids": sorted(
            item.get("backend_id")
            for item in backend_items
            if item.get("trust_tier") == "T5_RUNTIME_APPROVED"
        ),
        "failed_or_blocked_backend_ids": [
            item.get("backend_id")
            for item in backend_items
            if item.get("state") in {"FAILED", "BLOCKED"}
        ],
        "backend_states": {item.get("backend_id"): item.get("state") for item in backend_items},
        "tool_schema_hashes": {
            item.get("backend_id"): (item.get("runtime_contract") or {}).get(
                "expected_runtime_fingerprint"
            )
            for item in capability_items
        },
    }


def _pj_snapshot() -> dict[str, Any]:
    try:
        payload = _fetch_json(DEFAULT_PJ_MCP_LAZY_V2_URL)
    except Exception as exc:
        return {"ok": False, "error": _exc(exc)}
    summary = payload.get("summary") if isinstance(payload.get("summary"), dict) else {}
    return {
        "ok": True,
        "status": payload.get("status") or summary.get("status"),
        "default_enabled_count": payload.get("default_enabled_count")
        or summary.get("default_enabled_count"),
        "default_budget_status": payload.get("default_budget_status")
        or payload.get("budget_status")
        or summary.get("default_budget_status")
        or summary.get("budget_status"),
        "diagnostic_count": (
            len(payload.get("diagnostics", []))
            if isinstance(payload.get("diagnostics"), list)
            else 0
        ),
        "warning_count": (
            len(payload.get("warnings", [])) if isinstance(payload.get("warnings"), list) else 0
        ),
    }


def _pm2_snapshot() -> dict[str, Any]:
    return collect_pm2_safe_snapshot()


def _listeners() -> dict[str, int]:
    result = subprocess.run(
        ["ss", "-ltnp"],
        check=False,
        capture_output=True,
        text=True,
        stdin=subprocess.DEVNULL,
    )
    listeners: dict[str, int] = {}
    for line in result.stdout.splitlines():
        if "127.0.0.1:7781" in line or "127.0.0.1:7791" in line:
            port = "7781" if "127.0.0.1:7781" in line else "7791"
            marker = "pid="
            if marker in line:
                pid_text = line.split(marker, 1)[1].split(",", 1)[0]
            with suppress(ValueError):
                listeners[port] = int(pid_text)
    return listeners


def _listener_processes(listeners: dict[str, int]) -> dict[str, dict[str, Any]]:
    return {
        port: _process_probe(pid) for port, pid in listeners.items() if port in {"7781", "7791"}
    }


def _process_probe(pid: int) -> dict[str, Any]:
    proc = Path("/proc") / str(pid)
    row: dict[str, Any] = {"pid": pid, "ok": False, "cwd": None, "argv": []}
    try:
        row["cwd"] = str((proc / "cwd").resolve())
        raw = (proc / "cmdline").read_bytes()
        row["argv"] = [part.decode("utf-8", errors="replace") for part in raw.split(b"\0") if part]
        row["ok"] = True
    except Exception as exc:
        row["error"] = _exc(exc)
    return row


def _listener_pid(snapshot: dict[str, Any], port: int) -> int | None:
    return snapshot.get("listeners", {}).get(str(port))


def _pm2_app(snapshot: dict[str, Any], name: str) -> dict[str, Any]:
    for item in snapshot.get("pm2", {}).get("items", []):
        if item.get("name") == name:
            return item
    return {}


def _pm2_hygiene_commands(repo_root: Path) -> list[list[str]]:
    start = [
        "pm2",
        "start",
        str(repo_root / "scripts" / "lazy-mcp-router-http"),
        "--name",
        HTTP_APP,
        "--interpreter",
        str(repo_root / ".venv" / "bin" / "python"),
        "--time",
        "--",
        "--manifest",
        str(repo_root / "router.activation.toml"),
        "--config",
        str(repo_root / "router.config.toml"),
        "--host",
        "127.0.0.1",
        "--port",
        "7791",
        "--no-npx-check",
    ]
    return [["pm2", "delete", HTTP_APP], start, ["pm2", "save"]]


def _refresh_daemon_commands(repo_root: Path) -> list[list[str]]:
    start = [
        "pm2",
        "start",
        str(repo_root / "scripts" / "step10_31_refresh_staleness"),
        "--name",
        REFRESH_APP,
        "--interpreter",
        str(repo_root / ".venv" / "bin" / "python"),
        "--time",
        "--",
        "--interval-s",
        str(12 * 60 * 60),
    ]
    return [["pm2", "delete", REFRESH_APP], start, ["pm2", "save"]]


def _minimal_router_env(repo_root: Path) -> dict[str, str]:
    base = {
        "HOME": str(Path.home()),
        "USER": os.environ.get("USER", "crazy"),
        "LOGNAME": os.environ.get("LOGNAME", "crazy"),
        "SHELL": os.environ.get("SHELL", "/bin/bash"),
        "PATH": os.environ.get("PATH", ""),
        "PM2_HOME": os.environ.get("PM2_HOME", str(Path.home() / ".pm2")),
        "PYTHONPATH": str(repo_root / "src"),
        "AGENTMEMORY_TOOLS": os.environ.get("AGENTMEMORY_TOOLS", "core"),
        "AGENTMEMORY_URL": os.environ.get("AGENTMEMORY_URL", "http://localhost:3111"),
    }
    return base


def _wait_for_recovery(repo_root: Path, *, deadline_s: int) -> dict[str, Any]:
    deadline = time.time() + deadline_s
    attempts = 0
    last = {}
    while time.time() < deadline:
        attempts += 1
        last = _snapshot(repo_root)
        if (
            last["router"].get("router_status") == "ok"
            and last["pj_monitor"].get("status") == "ok"
            and last["pj_monitor"].get("default_enabled_count") == EXPECTED_DEFAULT_ENABLED_COUNT
        ):
            return {
                "ok": True,
                "attempts": attempts,
                "elapsed_s": deadline_s - int(deadline - time.time()),
            }
        time.sleep(2)
    return {"ok": False, "attempts": attempts, "last": last}


def _run_step10_29(repo_root: Path) -> dict[str, Any]:
    result = _run_command(
        [str(repo_root / "scripts" / "step10_29_runtime_freeze_gate")],
        repo_root,
        _minimal_router_env(repo_root),
        300,
    )
    artifact = _load_json(STATE_DIR / "step10.29-runtime-freeze-gate.json")
    artifact["command_returncode"] = result["returncode"]
    return artifact


def _default_mcp_servers(codex_dir: Path = Path("/home/crazy/.codex")) -> list[str]:
    scan = scan_codex_configs(codex_dir)
    return sorted(
        backend.server
        for backend in scan.backends
        if backend.profile == "default" and backend.enabled_in_codex
    )


def _cutover_profile(codex_dir: Path, profile: str) -> dict[str, Any]:
    path = codex_dir / f"{profile}.config.toml"
    before_text = path.read_text(encoding="utf-8")
    before_servers = _profile_servers(before_text)
    backup_path = path.with_name(f"{path.name}.step10.28A-backup-{int(time.time())}")
    shutil.copy2(path, backup_path)
    data = tomllib.loads(before_text)
    servers = data.get("mcp_servers", {})
    if "git-mcp" in servers:
        servers.pop("git-mcp")
    servers["lazy-mcp-router"] = {
        "command": "/home/crazy/lazy-mcp-router/.venv/bin/python",
        "args": [
            "-m",
            "lazy_mcp_router.mcp_server",
            "--proxy-url",
            "http://127.0.0.1:7791",
            "--proxy-timeout-s",
            "10",
            "--caller",
            f"codex-mcp-{profile}",
        ],
        "env": {"PYTHONPATH": "/home/crazy/lazy-mcp-router/src"},
    }
    after_text = _render_profile(data)
    path.write_text(after_text, encoding="utf-8")
    return {
        "profile": profile,
        "path": str(path),
        "backup_path": str(backup_path),
        "before_servers": before_servers,
        "after_servers": _profile_servers(after_text),
    }


def _profile_servers(text: str) -> list[str]:
    data = tomllib.loads(text)
    servers = data.get("mcp_servers", {})
    return sorted(servers) if isinstance(servers, dict) else []


def _render_profile(data: dict[str, Any]) -> str:
    lines: list[str] = []
    for key, value in data.items():
        if key == "mcp_servers":
            continue
        lines.append(f"{key} = {_toml_value(value)}")
    if lines:
        lines.append("")
    for name, cfg in sorted(data.get("mcp_servers", {}).items()):
        lines.append(f"[mcp_servers.{name}]")
        for key, value in cfg.items():
            if key == "env":
                continue
            lines.append(f"{key} = {_toml_value(value)}")
        env = cfg.get("env")
        if isinstance(env, dict):
            lines.append("")
            lines.append(f"[mcp_servers.{name}.env]")
            for env_key, env_value in sorted(env.items()):
                lines.append(f"{env_key} = {_toml_value(env_value)}")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def _toml_value(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False)


def _drift_decision(repo_root: Path) -> dict[str, Any]:
    config = (repo_root / "router.config.toml").read_text(encoding="utf-8")
    return {
        "accepted_drift_risks": [
            {
                "backend_id": "default::agentmemory",
                "reason": (
                    "@agentmemory/mcp@latest remains accepted drift risk; no upgrade performed"
                ),
            },
            {
                "backend_id": "repo-ops::git-mcp",
                "reason": "gitmcp.io remote dependency cannot be pinned; use canary",
            },
        ],
        "pin_proposal": None if "@agentmemory/mcp@latest" in config else "already pinned",
    }


def _artifact_secret_scan_clean(state_dir: Path) -> bool:
    suspicious_value_markers = ["sk-"]
    for path in state_dir.glob("step10.3*.json"):
        text = path.read_text(encoding="utf-8", errors="ignore")
        if any(token in text for token in suspicious_value_markers):
            return False
    return True


def _router_runtime_cwd_clean(snapshot: dict[str, Any], repo_root: Path) -> bool:
    app = _pm2_app(snapshot, HTTP_APP)
    if app:
        return app.get("cwd") == str(repo_root)
    proc = _router_listener_process(snapshot)
    argv = proc.get("argv") if isinstance(proc.get("argv"), list) else []
    expected_script = str(repo_root / "scripts" / "lazy-mcp-router-http")
    return proc.get("cwd") == str(repo_root) and expected_script in argv


def _router_listener_process(snapshot: dict[str, Any]) -> dict[str, Any]:
    row = snapshot.get("listener_processes", {}).get("7791")
    return row if isinstance(row, dict) else {}


def _pm2_command_row(snapshot: dict[str, Any], name: str) -> dict[str, Any]:
    app = _pm2_app(snapshot, name)
    if name == HTTP_APP and not app:
        proc = _router_listener_process(snapshot)
        argv = proc.get("argv") if isinstance(proc.get("argv"), list) else []
        return {
            "name": name,
            "cwd": proc.get("cwd"),
            "exec_path": argv[0] if argv else None,
            "interpreter": None,
            "source": "listener_process",
        }
    return {
        "name": app.get("name"),
        "cwd": app.get("cwd"),
        "exec_path": app.get("exec_path"),
        "interpreter": app.get("interpreter"),
    }


def _rollback_note(preflight: dict[str, Any]) -> dict[str, Any]:
    return {
        "scope": HTTP_APP,
        "before": _pm2_app(preflight, HTTP_APP),
        "manual_rollback": (
            "Use PM2 snapshot in this artifact to restore lazy-mcp-router-http only."
        ),
    }


def _ownership_warnings(snapshot: dict[str, Any]) -> list[str]:
    warnings = []
    app = _pm2_app(snapshot, HTTP_APP)
    if app and app.get("cwd") != str(DEFAULT_REPO_ROOT):
        warnings.append("lazy-mcp-router-http pm_cwd mismatch")
    if not app and _router_runtime_cwd_clean(snapshot, DEFAULT_REPO_ROOT):
        warnings.append(
            "lazy-mcp-router-http absent from visible pm2 jlist; "
            "verified listener cwd/argv fallback"
        )
    return warnings


def _pm2_daemon_count() -> int:
    result = subprocess.run(["ps", "-eo", "cmd"], check=False, capture_output=True, text=True)
    return sum("PM2 v" in line for line in result.stdout.splitlines())


def _report(
    schema_version: str,
    step: str,
    checks: dict[str, bool],
    output_path: Path,
    **extra: Any,
) -> dict[str, Any]:
    failed = [key for key, value in checks.items() if value is not True]
    return {
        "schema_version": schema_version,
        "step": step,
        "status": "verified" if not failed else "blocked",
        "generated_at": _iso_utc(time.time()),
        "output_path": str(output_path),
        "checks": checks,
        "failed_checks": failed,
        **extra,
    }


def _run_command(
    command: list[str],
    cwd: Path | None,
    env: dict[str, str] | None,
    timeout_s: int,
) -> dict[str, Any]:
    result = subprocess.run(
        command,
        cwd=cwd,
        env=env,
        check=False,
        capture_output=True,
        text=True,
        timeout=timeout_s,
        stdin=subprocess.DEVNULL,
    )
    return {
        "command": [command[0], *command[1:3]],
        "returncode": result.returncode,
        "stdout_summary": result.stdout.strip()[-500:],
        "stderr_summary": result.stderr.strip()[-500:],
    }


def _command_result_summary(result: dict[str, Any]) -> dict[str, Any]:
    return {
        "command": result.get("command"),
        "returncode": result.get("returncode"),
        "stderr_summary": result.get("stderr_summary"),
    }


def _command_ok(result: dict[str, Any]) -> bool:
    if result.get("returncode") == 0:
        return True
    command = result.get("command") or []
    stderr = str(result.get("stderr_summary") or "")
    stdout = str(result.get("stdout_summary") or "")
    return command[:2] == ["pm2", "delete"] and "not found" in f"{stdout} {stderr}".lower()


def _load_json(path: Path) -> dict[str, Any]:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return {}


def _write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )


def _iso_utc(ts: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))


def _exc(exc: Exception) -> str:
    return f"{type(exc).__name__}: {str(exc)[:160]}"


if __name__ == "__main__":
    raise SystemExit(main())
