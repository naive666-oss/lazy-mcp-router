from __future__ import annotations

import json
import subprocess
from pathlib import Path

from lazy_mcp_router.pm2_control_plane_doctor import (
    PM2_CONTROL_PLANE_DOCTOR_SCHEMA_VERSION,
    build_pm2_control_plane_doctor_report,
    main,
)


def _runner_factory(pm2_home: Path):
    dump = [
        {
            "name": "cc-pj-monitor",
            "pm_cwd": "/home/crazy/PJ-Monitor",
            "pm_exec_path": "/home/crazy/PJ-Monitor/.venv/bin/python",
            "exec_interpreter": "none",
            "args": [
                "-m",
                "uvicorn",
                "app.server:app",
                "--host",
                "127.0.0.1",
                "--port",
                "7781",
            ],
            "pm_pid_path": str(pm2_home / "pids" / "cc-pj-monitor-1.pid"),
            "env": {
                "OPENAI_API_KEY": "sk-SHOULD_NOT_LEAK",
                "TOKEN": "SECRET_VALUE_SHOULD_NOT_LEAK",
            },
        },
        {
            "name": "lazy-mcp-router-http",
            "pm_cwd": "/home/crazy/lazy-mcp-router",
            "pm_exec_path": "/home/crazy/lazy-mcp-router/scripts/lazy-mcp-router-http",
            "exec_interpreter": "/home/crazy/lazy-mcp-router/.venv/bin/python",
            "args": ["--port", "7791"],
            "pm_pid_path": str(pm2_home / "pids" / "lazy-mcp-router-http-9.pid"),
        },
    ]
    (pm2_home / "dump.pm2").write_text(json.dumps(dump), encoding="utf-8")
    (pm2_home / "dump.pm2.bak").write_text(json.dumps(dump), encoding="utf-8")
    (pm2_home / "pm2.pid").write_text("55821", encoding="utf-8")
    pid_dir = pm2_home / "pids"
    pid_dir.mkdir(parents=True)
    (pid_dir / "cc-pj-monitor-1.pid").write_text("67011", encoding="utf-8")
    (pid_dir / "lazy-mcp-router-http-9.pid").write_text("41423", encoding="utf-8")

    def run(cmd: list[str]) -> subprocess.CompletedProcess[str]:
        if cmd[:3] == ["ps", "-eo", "pid,ppid,etime,lstart,cmd"]:
            return subprocess.CompletedProcess(
                cmd,
                0,
                stdout=(
                    "  PID  PPID     ELAPSED                  STARTED CMD\n"
                    "  346     1  5-04:50:38 Wed Jun 10 16:34:48 2026 "
                    "PM2 v7.0.1: God Daemon (/home/crazy/.pm2)\n"
                    "55821 225075 1-19:39:08 Sun Jun 14 01:46:18 2026 "
                    "PM2 v7.0.1: God Daemon (/home/crazy/.pm2)\n"
                    "67011   346    22:41:21 Sun Jun 14 22:44:05 2026 "
                    "/home/crazy/PJ-Monitor/.venv/bin/python -m uvicorn app.server:app "
                    "--host 127.0.0.1 --port 7781\n"
                    "41423   346       39:56 Mon Jun 15 20:45:30 2026 "
                    "/home/crazy/lazy-mcp-router/.venv/bin/python "
                    "/home/crazy/lazy-mcp-router/scripts/lazy-mcp-router-http --port 7791\n"
                ),
                stderr="",
            )
        if cmd == ["pm2", "jlist"]:
            raise AssertionError("pm2 jlist must not run during split-brain preflight")
        if cmd == ["ss", "-ltnp"]:
            return subprocess.CompletedProcess(
                cmd,
                0,
                stdout=(
                    "State  Recv-Q Send-Q  Local Address:Port  Peer Address:Port Process\n"
                    'LISTEN 0 2048 127.0.0.1:7781 0.0.0.0:* users:(("python",pid=67011,fd=25))\n'
                    'LISTEN 0 5 127.0.0.1:7791 0.0.0.0:* users:(("python",pid=41423,fd=5))\n'
                ),
                stderr="",
            )
        if cmd == ["ss", "-xlpn"]:
            return subprocess.CompletedProcess(
                cmd,
                0,
                stdout=(
                    "Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"
                    f"u_str LISTEN 0 511 {pm2_home / 'rpc.sock'} 123 * 0 "
                    'users:(("node",pid=55821,fd=18))\n'
                ),
                stderr="",
            )
        raise AssertionError(cmd)

    return run


def _fetcher(url: str):
    if url.endswith("/api/health"):
        return {"status": "ok"}
    if url.endswith("/healthz"):
        return {"ok": True}
    if url.endswith("/status"):
        return {"router_status": "ok"}
    raise AssertionError(url)


def test_pm2_control_plane_doctor_reports_split_brain_without_secret_values(
    tmp_path: Path,
) -> None:
    repo_root = tmp_path / "repo"
    pm2_home = tmp_path / ".pm2"
    repo_root.mkdir()
    pm2_home.mkdir()

    report = build_pm2_control_plane_doctor_report(
        repo_root=repo_root,
        pm2_home=pm2_home,
        output_path=repo_root / "state" / "step10.39-lite-pm2-control-plane-doctor.json",
        runner=_runner_factory(pm2_home),
        fetch_json=_fetcher,
        now=1234.0,
    )

    assert report["schema_version"] == PM2_CONTROL_PLANE_DOCTOR_SCHEMA_VERSION
    assert report["status"] == "blocked"
    assert report["failed_checks"] == ["pm2_cli_readable"]
    assert report["daemon_summary"]["daemon_count"] == 2
    assert report["pm2_pid_file"]["pid"] == 55821
    assert report["daemon_summary"]["live_app_daemon_candidates"] == [346]
    assert "pm2_daemon_split_brain" in report["warnings"]
    assert "pm2_jlist_skipped_unsafe_control_plane" in report["warnings"]
    assert report["pm2_cli"]["safe_to_call_pm2"] is False
    assert report["pm2_cli"]["skip_reason"] == "pm2_daemon_count_2"
    assert report["dump_summary"]["secret_patterns_detected"] is True
    assert report["recommended_apply_strategy"]["strategy"] == "controlled_full_pm2_replacement"

    artifact_text = Path(report["output_path"]).read_text(encoding="utf-8")
    assert "sk-SHOULD_NOT_LEAK" not in artifact_text
    assert "SECRET_VALUE_SHOULD_NOT_LEAK" not in artifact_text
    assert "OPENAI_API_KEY" not in artifact_text


def test_pm2_control_plane_doctor_blocks_missing_core_listener(tmp_path: Path) -> None:
    repo_root = tmp_path / "repo"
    pm2_home = tmp_path / ".pm2"
    repo_root.mkdir()
    pm2_home.mkdir()
    runner = _runner_factory(pm2_home)

    def missing_7791_runner(cmd: list[str]) -> subprocess.CompletedProcess[str]:
        if cmd == ["ss", "-ltnp"]:
            return subprocess.CompletedProcess(
                cmd,
                0,
                stdout=(
                    "State  Recv-Q Send-Q  Local Address:Port  Peer Address:Port Process\n"
                    'LISTEN 0 2048 127.0.0.1:7781 0.0.0.0:* users:(("python",pid=67011,fd=25))\n'
                ),
                stderr="",
            )
        return runner(cmd)

    report = build_pm2_control_plane_doctor_report(
        repo_root=repo_root,
        pm2_home=pm2_home,
        output_path=repo_root / "state" / "doctor.json",
        runner=missing_7791_runner,
        fetch_json=_fetcher,
        write=False,
    )

    assert report["status"] == "blocked"
    assert "core_listeners_present" in report["failed_checks"]


def test_pm2_control_plane_doctor_cli_dry_run_does_not_write(tmp_path: Path, capsys) -> None:
    repo_root = tmp_path / "repo"
    pm2_home = tmp_path / ".pm2"
    repo_root.mkdir()
    pm2_home.mkdir()
    output = repo_root / "state" / "doctor.json"

    code = main(
        [
            "--repo-root",
            str(repo_root),
            "--pm2-home",
            str(pm2_home),
            "--output",
            str(output),
            "--dry-run",
            "--pretty",
        ],
        runner=_runner_factory(pm2_home),
        fetch_json=_fetcher,
    )

    captured = capsys.readouterr()
    assert code == 1
    assert '"schema_version": "step10.39_lite.pm2_control_plane_doctor.v1"' in captured.out
    assert not output.exists()


def test_pm2_control_plane_doctor_accepts_hardened_secret_dump(tmp_path: Path) -> None:
    repo_root = tmp_path / "repo"
    pm2_home = tmp_path / ".pm2"
    repo_root.mkdir()
    pm2_home.mkdir()
    runner = _runner_factory(pm2_home)
    (pm2_home / "dump.pm2").chmod(0o600)
    (pm2_home / "dump.pm2.bak").chmod(0o600)

    report = build_pm2_control_plane_doctor_report(
        repo_root=repo_root,
        pm2_home=pm2_home,
        output_path=repo_root / "state" / "doctor.json",
        runner=runner,
        fetch_json=_fetcher,
        write=False,
    )

    assert report["dump_summary"]["secret_patterns_detected"] is True
    assert report["dump_summary"]["permission_hardened"] is True
    assert "dump_pm2_contains_secret_patterns_sanitized" not in report["warnings"]
    assert report["risk_assessment"]["secret_reporting_risk"] == "accepted_hardened"
