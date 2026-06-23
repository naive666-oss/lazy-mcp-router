from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

from lazy_mcp_router.pm2_dump_hygiene import (
    PM2_DUMP_HYGIENE_APPLY_SCHEMA_VERSION,
    PM2_DUMP_HYGIENE_SCHEMA_VERSION,
    _artifact_secret_clean,
    build_pm2_dump_hygiene_apply_report,
    build_pm2_dump_hygiene_report,
)


def _completed(cmd: list[str], stdout: str = "") -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(cmd, 0, stdout=stdout, stderr="")


def _ps(rows: list[tuple[int, int, str]]) -> str:
    out = ["  PID  PPID     ELAPSED                  STARTED CMD"]
    for pid, ppid, cmd in rows:
        out.append(f"{pid} {ppid} 00:01:00 Tue Jun 16 00:00:00 2026 {cmd}")
    return "\n".join(out) + "\n"


def _socket(pm2_home: Path, pid: int) -> str:
    return (
        "Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"
        f"u_str LISTEN 0 511 {pm2_home / 'pub.sock'} 123 * 0 "
        f'users:(("node",pid={pid},fd=18))\n'
        f"u_str LISTEN 0 511 {pm2_home / 'rpc.sock'} 124 * 0 "
        f'users:(("node",pid={pid},fd=19))\n'
    )


def _fetcher(url: str) -> dict[str, Any]:
    if url.endswith("/status"):
        return {"router_status": "ok"}
    if url.endswith("/api/health"):
        return {"status": "ok"}
    raise AssertionError(url)


def _write_dump(pm2_home: Path, apps: list[dict[str, Any]]) -> None:
    (pm2_home / "dump.pm2").write_text(json.dumps(apps), encoding="utf-8")
    (pm2_home / "dump.pm2.bak").write_text(json.dumps(apps), encoding="utf-8")


def test_pm2_dump_hygiene_redacts_secret_values_and_lists_stale_pids(tmp_path: Path) -> None:
    pm2_home = tmp_path / ".pm2"
    pid_dir = pm2_home / "pids"
    pid_dir.mkdir(parents=True)
    (pm2_home / "pm2.pid").write_text("100", encoding="utf-8")
    (pid_dir / "alpha-0.pid").write_text("111", encoding="utf-8")
    (pid_dir / "old-app-1.pid").write_text("999", encoding="utf-8")
    (pid_dir / "empty-app-2.pid").write_text("", encoding="utf-8")
    _write_dump(
        pm2_home,
        [
            {
                "name": "alpha",
                "pm_id": 0,
                "status": "online",
                "pm_exec_path": "/usr/bin/python3",
                "pm_pid_path": str(pid_dir / "alpha-0.pid"),
                "env": {
                    "OPENAI_API_KEY": "sk-SHOULD_NOT_LEAK",
                    "NORMAL_VALUE": "visible",
                },
            }
        ],
    )

    def run(cmd: list[str]) -> subprocess.CompletedProcess[str]:
        if cmd[:3] == ["ps", "-eo", "pid,ppid,etime,lstart,cmd"]:
            return _completed(
                cmd,
                _ps(
                    [
                        (100, 1, "PM2 v7.0.1: God Daemon (/tmp/.pm2)"),
                        (111, 100, "/usr/bin/python3 app.py"),
                    ]
                ),
            )
        if cmd == ["ss", "-xlpn"]:
            return _completed(cmd, _socket(pm2_home, 100))
        if cmd == ["pm2", "jlist"]:
            return _completed(cmd, "[]")
        raise AssertionError(cmd)

    report = build_pm2_dump_hygiene_report(
        repo_root=tmp_path / "repo",
        pm2_home=pm2_home,
        output_path=tmp_path / "state" / "step10.45.json",
        runner=run,
        fetch_json=_fetcher,
        now=1234.0,
    )

    assert report["schema_version"] == PM2_DUMP_HYGIENE_SCHEMA_VERSION
    assert report["status"] == "warn"
    assert report["failed_checks"] == []
    assert report["final_recommendation"] == "READY-FOR-10.46-APPLY"
    assert report["dump_pm2"]["apps"][0]["sensitive_env_keys"] == ["OPENAI_API_KEY"]
    assert {row["name"] for row in report["would_clean_pid_files"]} == {
        "empty-app-2.pid",
        "old-app-1.pid",
    }
    assert report["pid_files"]["live_count"] == 1

    artifact_text = Path(report["output_path"]).read_text(encoding="utf-8")
    assert "OPENAI_API_KEY" in artifact_text
    assert "sk-SHOULD_NOT_LEAK" not in artifact_text
    assert "NORMAL_VALUE" not in artifact_text


def test_pm2_dump_hygiene_marks_owner_mismatch_for_manual_review(tmp_path: Path) -> None:
    pm2_home = tmp_path / ".pm2"
    pid_dir = pm2_home / "pids"
    pid_dir.mkdir(parents=True)
    (pm2_home / "pm2.pid").write_text("100", encoding="utf-8")
    (pid_dir / "beta-0.pid").write_text("222", encoding="utf-8")
    _write_dump(
        pm2_home,
        [
            {
                "name": "beta",
                "pm_id": 0,
                "status": "online",
                "pm_exec_path": "/usr/bin/python3",
                "pm_pid_path": str(pid_dir / "beta-0.pid"),
                "env": {},
            }
        ],
    )

    def run(cmd: list[str]) -> subprocess.CompletedProcess[str]:
        if cmd[:3] == ["ps", "-eo", "pid,ppid,etime,lstart,cmd"]:
            return _completed(
                cmd,
                _ps(
                    [
                        (100, 1, "PM2 v7.0.1: God Daemon (/tmp/.pm2)"),
                        (222, 100, "/bin/sleep 60"),
                    ]
                ),
            )
        if cmd == ["ss", "-xlpn"]:
            return _completed(cmd, _socket(pm2_home, 100))
        if cmd == ["pm2", "jlist"]:
            return _completed(cmd, "[]")
        raise AssertionError(cmd)

    report = build_pm2_dump_hygiene_report(
        repo_root=tmp_path / "repo",
        pm2_home=pm2_home,
        output_path=tmp_path / "state" / "step10.45.json",
        runner=run,
        fetch_json=_fetcher,
        write=False,
    )

    assert report["final_recommendation"] == "NEED-MANUAL-REVIEW"
    assert report["manual_review_pid_files"][0]["status"] == "pid_owner_mismatch"
    assert report["would_clean_pid_files"] == []


def test_pm2_dump_hygiene_blocks_artifact_secret_leak() -> None:
    assert _artifact_secret_clean({"safe": "OPENAI_API_KEY"}) is True
    assert _artifact_secret_clean({"leak": "sk-SHOULD_NOT_LEAK"}) is False


def test_pm2_dump_hygiene_apply_backs_up_chmods_and_removes_stale_pids(
    tmp_path: Path,
) -> None:
    repo_root = tmp_path / "repo"
    pm2_home = tmp_path / ".pm2"
    pid_dir = pm2_home / "pids"
    repo_root.mkdir()
    pid_dir.mkdir(parents=True)
    dump = pm2_home / "dump.pm2"
    dump_bak = pm2_home / "dump.pm2.bak"
    live_pid = pid_dir / "alpha-0.pid"
    stale_pid = pid_dir / "old-app-1.pid"
    empty_pid = pid_dir / "empty-app-2.pid"
    (pm2_home / "pm2.pid").write_text("100", encoding="utf-8")
    live_pid.write_text("111", encoding="utf-8")
    stale_pid.write_text("999", encoding="utf-8")
    empty_pid.write_text("", encoding="utf-8")
    _write_dump(
        pm2_home,
        [
            {
                "name": "alpha",
                "pm_id": 0,
                "status": "online",
                "pm_exec_path": "/usr/bin/python3",
                "pm_pid_path": str(live_pid),
                "env": {"OPENAI_API_KEY": "sk-SHOULD_NOT_LEAK"},
            }
        ],
    )
    dump.chmod(0o644)
    dump_bak.chmod(0o644)

    def run(cmd: list[str]) -> subprocess.CompletedProcess[str]:
        if cmd[:3] == ["ps", "-eo", "pid,ppid,etime,lstart,cmd"]:
            return _completed(
                cmd,
                _ps(
                    [
                        (100, 1, "PM2 v7.0.1: God Daemon (/tmp/.pm2)"),
                        (111, 100, "/usr/bin/python3 app.py"),
                    ]
                ),
            )
        if cmd == ["ss", "-xlpn"]:
            return _completed(cmd, _socket(pm2_home, 100))
        if cmd == ["pm2", "jlist"]:
            return _completed(cmd, "[]")
        raise AssertionError(cmd)

    report = build_pm2_dump_hygiene_apply_report(
        repo_root=repo_root,
        pm2_home=pm2_home,
        output_path=repo_root / "state" / "step10.46.json",
        runner=run,
        fetch_json=_fetcher,
        now=1234.0,
    )

    assert report["schema_version"] == PM2_DUMP_HYGIENE_APPLY_SCHEMA_VERSION
    assert report["status"] == "verified"
    assert report["failed_checks"] == []
    assert live_pid.exists()
    assert not stale_pid.exists()
    assert not empty_pid.exists()
    assert oct(dump.stat().st_mode & 0o777) == "0o600"
    assert oct(dump_bak.stat().st_mode & 0o777) == "0o600"
    backup_path = Path(report["backup"]["path"])
    assert (backup_path / "dump.pm2").exists()
    assert (backup_path / "dump.pm2.bak").exists()
    assert (backup_path / "pids" / "old-app-1.pid").exists()
    assert report["postflight"]["pid_files"]["stale_count"] == 0
    assert report["postflight"]["warnings"] == []

    artifact_text = Path(report["output_path"]).read_text(encoding="utf-8")
    assert "OPENAI_API_KEY" in artifact_text
    assert "sk-SHOULD_NOT_LEAK" not in artifact_text


def test_pm2_dump_hygiene_apply_blocks_manual_review_without_mutation(tmp_path: Path) -> None:
    repo_root = tmp_path / "repo"
    pm2_home = tmp_path / ".pm2"
    pid_dir = pm2_home / "pids"
    repo_root.mkdir()
    pid_dir.mkdir(parents=True)
    dump = pm2_home / "dump.pm2"
    (pm2_home / "pm2.pid").write_text("100", encoding="utf-8")
    (pid_dir / "beta-0.pid").write_text("222", encoding="utf-8")
    _write_dump(
        pm2_home,
        [
            {
                "name": "beta",
                "pm_id": 0,
                "status": "online",
                "pm_exec_path": "/usr/bin/python3",
                "pm_pid_path": str(pid_dir / "beta-0.pid"),
                "env": {},
            }
        ],
    )
    dump.chmod(0o644)

    def run(cmd: list[str]) -> subprocess.CompletedProcess[str]:
        if cmd[:3] == ["ps", "-eo", "pid,ppid,etime,lstart,cmd"]:
            return _completed(
                cmd,
                _ps(
                    [
                        (100, 1, "PM2 v7.0.1: God Daemon (/tmp/.pm2)"),
                        (222, 100, "/bin/sleep 60"),
                    ]
                ),
            )
        if cmd == ["ss", "-xlpn"]:
            return _completed(cmd, _socket(pm2_home, 100))
        if cmd == ["pm2", "jlist"]:
            return _completed(cmd, "[]")
        raise AssertionError(cmd)

    report = build_pm2_dump_hygiene_apply_report(
        repo_root=repo_root,
        pm2_home=pm2_home,
        output_path=repo_root / "state" / "step10.46.json",
        runner=run,
        fetch_json=_fetcher,
        now=1234.0,
    )

    assert report["status"] == "blocked"
    assert "no_manual_review_pid_files" in report["failed_checks"]
    assert (pid_dir / "beta-0.pid").exists()
    assert oct(dump.stat().st_mode & 0o777) == "0o644"
    assert report["backup"]["created"] is False
