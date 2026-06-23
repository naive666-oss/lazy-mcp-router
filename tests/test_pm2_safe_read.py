from __future__ import annotations

import json
import subprocess
from pathlib import Path

from lazy_mcp_router.pm2_safe_read import collect_pm2_safe_snapshot


def _completed(
    cmd: list[str],
    stdout: str = "",
    returncode: int = 0,
) -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(cmd, returncode, stdout=stdout, stderr="")


def _ps(*, daemon_pids: list[int], extra: str = "") -> str:
    rows = ["  PID  PPID     ELAPSED                  STARTED CMD"]
    for pid in daemon_pids:
        rows.append(
            f"{pid}     1  00:00:10 Tue Jun 16 00:00:00 2026 "
            "PM2 v7.0.1: God Daemon (/home/crazy/.pm2)"
        )
    if extra:
        rows.append(extra)
    return "\n".join(rows) + "\n"


def _socket(pid: int, pm2_home: Path) -> str:
    return (
        "Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"
        f"u_str LISTEN 0 511 {pm2_home / 'rpc.sock'} 123 * 0 "
        f'users:(("node",pid={pid},fd=18))\n'
        f"u_str LISTEN 0 511 {pm2_home / 'pub.sock'} 124 * 0 "
        f'users:(("node",pid={pid},fd=19))\n'
    )


def test_pm2_safe_snapshot_reads_jlist_only_after_single_daemon_gate(tmp_path: Path) -> None:
    pm2_home = tmp_path / ".pm2"
    pm2_home.mkdir()
    (pm2_home / "pm2.pid").write_text("100", encoding="utf-8")
    calls: list[list[str]] = []

    def run(cmd: list[str]) -> subprocess.CompletedProcess[str]:
        calls.append(cmd)
        if cmd[:3] == ["ps", "-eo", "pid,ppid,etime,lstart,cmd"]:
            return _completed(cmd, _ps(daemon_pids=[100]))
        if cmd == ["ss", "-xlpn"]:
            return _completed(cmd, _socket(100, pm2_home))
        if cmd == ["pm2", "jlist"]:
            return _completed(
                cmd,
                json.dumps(
                    [
                        {
                            "name": "lazy-mcp-router-http",
                            "pid": 222,
                            "pm2_env": {
                                "status": "online",
                                "pm_cwd": "/home/crazy/lazy-mcp-router",
                                "pm_exec_path": (
                                    "/home/crazy/lazy-mcp-router/scripts/lazy-mcp-router-http"
                                ),
                                "exec_interpreter": "python",
                            },
                            "monit": {"memory": 1048576, "cpu": 0},
                        }
                    ]
                ),
            )
        raise AssertionError(cmd)

    snapshot = collect_pm2_safe_snapshot(pm2_home=pm2_home, runner=run)

    assert snapshot["ok"] is True
    assert snapshot["safe_to_call_pm2"] is True
    assert snapshot["visible_app_names"] == ["lazy-mcp-router-http"]
    assert ["pm2", "jlist"] in calls


def test_pm2_safe_snapshot_skips_jlist_when_multiple_daemons(tmp_path: Path) -> None:
    pm2_home = tmp_path / ".pm2"
    pm2_home.mkdir()
    (pm2_home / "pm2.pid").write_text("200", encoding="utf-8")
    calls: list[list[str]] = []

    def run(cmd: list[str]) -> subprocess.CompletedProcess[str]:
        calls.append(cmd)
        if cmd[:3] == ["ps", "-eo", "pid,ppid,etime,lstart,cmd"]:
            return _completed(cmd, _ps(daemon_pids=[100, 200]))
        if cmd == ["ss", "-xlpn"]:
            return _completed(cmd, _socket(200, pm2_home))
        if cmd == ["pm2", "jlist"]:
            raise AssertionError("pm2 jlist must not run when preflight is unsafe")
        raise AssertionError(cmd)

    snapshot = collect_pm2_safe_snapshot(pm2_home=pm2_home, runner=run)

    assert snapshot["ok"] is False
    assert snapshot["safe_to_call_pm2"] is False
    assert snapshot["skip_reason"] == "pm2_daemon_count_2"
    assert ["pm2", "jlist"] not in calls


def test_pm2_safe_snapshot_blocks_pidfile_mismatch_without_jlist(tmp_path: Path) -> None:
    pm2_home = tmp_path / ".pm2"
    pm2_home.mkdir()
    (pm2_home / "pm2.pid").write_text("999", encoding="utf-8")
    calls: list[list[str]] = []

    def run(cmd: list[str]) -> subprocess.CompletedProcess[str]:
        calls.append(cmd)
        if cmd[:3] == ["ps", "-eo", "pid,ppid,etime,lstart,cmd"]:
            return _completed(cmd, _ps(daemon_pids=[100]))
        if cmd == ["ss", "-xlpn"]:
            return _completed(cmd, _socket(100, pm2_home))
        if cmd == ["pm2", "jlist"]:
            raise AssertionError("pm2 jlist must not run when pidfile mismatches")
        raise AssertionError(cmd)

    snapshot = collect_pm2_safe_snapshot(pm2_home=pm2_home, runner=run)

    assert snapshot["ok"] is False
    assert snapshot["skip_reason"] == "pm2_pid_file_mismatch"
    assert ["pm2", "jlist"] not in calls


def test_pm2_safe_snapshot_blocks_socket_owner_mismatch_without_jlist(tmp_path: Path) -> None:
    pm2_home = tmp_path / ".pm2"
    pm2_home.mkdir()
    (pm2_home / "pm2.pid").write_text("100", encoding="utf-8")
    calls: list[list[str]] = []

    def run(cmd: list[str]) -> subprocess.CompletedProcess[str]:
        calls.append(cmd)
        if cmd[:3] == ["ps", "-eo", "pid,ppid,etime,lstart,cmd"]:
            return _completed(cmd, _ps(daemon_pids=[100]))
        if cmd == ["ss", "-xlpn"]:
            return _completed(cmd, _socket(999, pm2_home))
        if cmd == ["pm2", "jlist"]:
            raise AssertionError("pm2 jlist must not run when socket owner mismatches")
        raise AssertionError(cmd)

    snapshot = collect_pm2_safe_snapshot(pm2_home=pm2_home, runner=run)

    assert snapshot["ok"] is False
    assert snapshot["skip_reason"] == "pm2_socket_owner_mismatch"
    assert ["pm2", "jlist"] not in calls


def test_pm2_safe_snapshot_rejects_non_json_stdout_without_leaking_raw_text(tmp_path: Path) -> None:
    pm2_home = tmp_path / ".pm2"
    pm2_home.mkdir()
    (pm2_home / "pm2.pid").write_text("100", encoding="utf-8")

    def run(cmd: list[str]) -> subprocess.CompletedProcess[str]:
        if cmd[:3] == ["ps", "-eo", "pid,ppid,etime,lstart,cmd"]:
            return _completed(cmd, _ps(daemon_pids=[100]))
        if cmd == ["ss", "-xlpn"]:
            return _completed(cmd, _socket(100, pm2_home))
        if cmd == ["pm2", "jlist"]:
            return _completed(
                cmd,
                "[PM2] Spawning PM2 daemon with pm2_home=/tmp/SHOULD_NOT_LEAK\n[]",
            )
        raise AssertionError(cmd)

    snapshot = collect_pm2_safe_snapshot(pm2_home=pm2_home, runner=run)

    assert snapshot["ok"] is False
    assert snapshot["safe_to_call_pm2"] is True
    assert snapshot["error"] == "pm2_jlist_non_json_stdout"
    assert "SHOULD_NOT_LEAK" not in json.dumps(snapshot)
