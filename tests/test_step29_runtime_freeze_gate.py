from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from lazy_mcp_router.runtime_freeze_gate import (
    EXPECTED_T5_BACKENDS,
    RUNTIME_FREEZE_GATE_SCHEMA_VERSION,
    RuntimeFreezeGateConfig,
    build_runtime_freeze_gate_report,
)


def _write_fixture_files(
    root: Path,
    codex_dir: Path,
    *,
    default_servers: list[str] | None = None,
) -> None:
    root.mkdir()
    (root / "state").mkdir()
    (root / "router.activation.toml").write_text('[activation]\nname = "test"\n', encoding="utf-8")
    (root / "router.config.toml").write_text(
        """
[router]

[router.backends."default::agentmemory"]
enabled = true
runtime_enabled = true
runtime_fingerprint = "sha256:agentmemory"
allowed_tools = [
  "memory_audit",
  "memory_recall",
  "memory_sessions",
  "memory_smart_search",
]
required_env = ["AGENTMEMORY_TOOLS", "AGENTMEMORY_URL"]
env_allowlist = ["AGENTMEMORY_TOOLS", "AGENTMEMORY_URL"]
allow_unknown_tools = false
allow_write_tools = false
argv_allowlist = [["npx", "-y", "@agentmemory/mcp@latest"]]

[router.backends."default::agentmemory".tool_risks]
memory_audit = "read"
memory_recall = "read"
memory_sessions = "read"
memory_smart_search = "read"

[router.backends."repo-ops::git-mcp"]
enabled = true
runtime_enabled = true
runtime_fingerprint = "sha256:gitmcp"
allowed_tools = ["fetch_generic_url_content"]
tool_risks = { fetch_generic_url_content = "read" }
allow_unknown_tools = false
allow_write_tools = false

[router.backends."public-intel::open-threads"]
enabled = true
runtime_enabled = true
runtime_fingerprint = "sha256:open-threads"
allowed_tools = [
  "search_threads",
  "get_threads_profile",
  "get_threads_user_posts",
  "get_threads_post",
  "add_threads_watch",
  "get_threads_watch",
  "delete_threads_watch",
  "run_threads_watch_once",
  "query_threads_index",
  "export_threads_dataset",
]
allow_unknown_tools = false
allow_write_tools = false

[router.backends."public-intel::open-threads".tool_risks]
search_threads = "read"
get_threads_profile = "read"
get_threads_user_posts = "read"
get_threads_post = "read"
add_threads_watch = "read"
get_threads_watch = "read"
delete_threads_watch = "read"
run_threads_watch_once = "read"
query_threads_index = "read"
export_threads_dataset = "read"

[router.backends."synthetic::canary"]
enabled = true
runtime_enabled = true
runtime_fingerprint = "sha256:canary"
allowed_tools = ["echo"]
tool_risks = { echo = "read" }
allow_unknown_tools = false
allow_write_tools = false
""",
        encoding="utf-8",
    )
    (root / "state" / "step10.13-shadow-profile-smoke.json").write_text(
        json.dumps(
            {
                "status": "ok",
                "profile_name": "lazy-router-shadow",
                "profile_server_names": ["lazy-mcp-router"],
                "smoke_result": {
                    "load_ok": True,
                    "call_ok": True,
                    "call_result_contains": True,
                },
                "ts": 900.0,
            }
        ),
        encoding="utf-8",
    )
    codex_dir.mkdir()
    servers = default_servers or ["lazy-mcp-router"]
    lines = []
    for name in servers:
        lines.extend(
            [
                f"[mcp_servers.{name}]",
                'command = "npx"',
                'args = ["server"]',
                "",
            ]
        )
    (codex_dir / "config.toml").write_text("\n".join(lines), encoding="utf-8")


def _fetcher(url: str) -> dict[str, Any]:
    if url.endswith("/healthz"):
        return {"ok": True, "session_id": "router_test"}
    if url.endswith("/status"):
        return {"router_status": "ok", "receipt_count": 8}
    if url.endswith("/backends"):
        return {
            "items": [
                {
                    "backend_id": backend_id,
                    "trust_tier": "T5_RUNTIME_APPROVED",
                    "state": "HOT" if backend_id != "synthetic::canary" else "COLD",
                    "missing_env_keys": [],
                }
                for backend_id in EXPECTED_T5_BACKENDS
            ]
        }
    if url.endswith("/capabilities"):
        return {
            "items": [
                {
                    "backend_id": "default::agentmemory",
                    "runtime_contract": {"expected_runtime_fingerprint": "sha256:agentmemory"},
                    "tools": [
                        {"name": "memory_audit", "schema_hash": "audit"},
                        {"name": "memory_recall", "schema_hash": "recall"},
                        {"name": "memory_sessions", "schema_hash": "sessions"},
                        {"name": "memory_smart_search", "schema_hash": "smart"},
                    ],
                },
                {
                    "backend_id": "repo-ops::git-mcp",
                    "runtime_contract": {"expected_runtime_fingerprint": "sha256:gitmcp"},
                    "tools": [{"name": "fetch_generic_url_content", "schema_hash": "git"}],
                },
                {
                    "backend_id": "public-intel::open-threads",
                    "runtime_contract": {"expected_runtime_fingerprint": "sha256:open-threads"},
                    "tools": [
                        {"name": "search_threads", "schema_hash": "threads-search"},
                        {"name": "get_threads_profile", "schema_hash": "threads-profile"},
                    ],
                },
                {
                    "backend_id": "synthetic::canary",
                    "runtime_contract": {"expected_runtime_fingerprint": "sha256:canary"},
                    "tools": [{"name": "echo", "schema_hash": "echo"}],
                },
            ]
        }
    if url.endswith("/receipts/recent"):
        return {"items": [{"receipt_id": "evt_1"}]}
    if url.endswith("/api/codex/mcp-lazy/v2"):
        return {
            "status": "ok",
            "default_enabled_count": 1,
            "default_budget_status": "ideal",
            "diagnostics": [],
            "warnings": [],
            "router": {"control_routes_seen": []},
        }
    raise AssertionError(url)


def _runner(_command: list[str], _cwd: Path, _timeout_s: int) -> dict[str, Any]:
    return {"returncode": 0, "stdout": "", "stderr": "", "timed_out": False}


def _pm2_rows() -> list[dict[str, Any]]:
    return [
        {
            "name": "cc-pj-monitor",
            "status": "online",
            "pid": 11,
            "restart_time": 1,
            "memory_mb": 80.0,
            "cpu": 0,
            "cwd": "/home/crazy/PJ-Monitor",
            "exec_path": "/home/crazy/PJ-Monitor/server.js",
            "interpreter": "node",
        },
        {
            "name": "lazy-mcp-router-http",
            "status": "online",
            "pid": 12,
            "restart_time": 1,
            "memory_mb": 24.0,
            "cpu": 0,
            "cwd": "/home/crazy/PJ-Monitor",
            "exec_path": "/home/crazy/lazy-mcp-router/scripts/lazy-mcp-router-http",
            "interpreter": "/home/crazy/lazy-mcp-router/.venv/bin/python",
        },
    ]


def _config(tmp_path: Path) -> RuntimeFreezeGateConfig:
    return RuntimeFreezeGateConfig(
        repo_root=tmp_path / "repo",
        codex_dir=tmp_path / ".codex",
        output_path=tmp_path / "repo" / "state" / "step10.29-runtime-freeze-gate.json",
        write=True,
    )


def test_runtime_freeze_gate_verified_with_pm2_warning(tmp_path: Path) -> None:
    config = _config(tmp_path)
    _write_fixture_files(config.repo_root, config.codex_dir)

    report = build_runtime_freeze_gate_report(
        config,
        fetch_json=_fetcher,
        command_runner=_runner,
        pm2_provider=_pm2_rows,
        now=1000.0,
    )

    assert report["schema_version"] == RUNTIME_FREEZE_GATE_SCHEMA_VERSION
    assert report["status"] == "verified"
    assert report["failed_checks"] == []
    assert report["default_mcp_servers"] == ["lazy-mcp-router"]
    assert report["router"]["t5_backend_ids"] == EXPECTED_T5_BACKENDS
    assert report["security_guards"]["agentmemory_forbidden_tools_seen"] == []
    assert report["security_guards"]["included_secret_values"] is False
    assert report["next_step_recommendation"] == "Step 10.30 PM2 Daemon Hygiene"
    assert "SECRET" not in config.output_path.read_text(encoding="utf-8")


def test_runtime_freeze_gate_blocks_on_default_drift(tmp_path: Path) -> None:
    config = _config(tmp_path)
    _write_fixture_files(config.repo_root, config.codex_dir, default_servers=["git-mcp"])

    report = build_runtime_freeze_gate_report(
        config,
        fetch_json=_fetcher,
        command_runner=_runner,
        pm2_provider=_pm2_rows,
        now=1000.0,
    )

    assert report["status"] == "blocked"
    assert "default_exact_surface" in report["failed_checks"]


def test_runtime_freeze_gate_blocks_on_pj_failure(tmp_path: Path) -> None:
    config = _config(tmp_path)
    _write_fixture_files(config.repo_root, config.codex_dir)

    def fetcher(url: str) -> dict[str, Any]:
        if url.endswith("/api/codex/mcp-lazy/v2"):
            raise RuntimeError("offline")
        return _fetcher(url)

    report = build_runtime_freeze_gate_report(
        config,
        fetch_json=fetcher,
        command_runner=_runner,
        pm2_provider=_pm2_rows,
        now=1000.0,
    )

    assert report["status"] == "blocked"
    assert "pj_monitor_ok" in report["failed_checks"]


def test_runtime_freeze_gate_blocks_on_stale_shadow(tmp_path: Path) -> None:
    config = _config(tmp_path)
    _write_fixture_files(config.repo_root, config.codex_dir)

    report = build_runtime_freeze_gate_report(
        config,
        fetch_json=_fetcher,
        command_runner=_runner,
        pm2_provider=_pm2_rows,
        now=900.0 + 24 * 60 * 60 + 1,
    )

    assert report["status"] == "blocked"
    assert "shadow_profile_fresh" in report["failed_checks"]


def test_runtime_freeze_gate_downgrades_codex_shadow_cancellation(tmp_path: Path) -> None:
    config = _config(tmp_path)
    _write_fixture_files(config.repo_root, config.codex_dir)
    (config.repo_root / "state" / "step10.13-shadow-profile-smoke.json").write_text(
        json.dumps(
            {
                "status": "blocked",
                "profile_name": "lazy-router-shadow",
                "profile_server_names": ["lazy-mcp-router"],
                "failure_reason": "list_backends returned: user cancelled MCP tool call",
                "smoke_result": {
                    "load_ok": False,
                    "call_ok": False,
                    "call_result_contains": False,
                },
                "ts": 1000.0,
            }
        ),
        encoding="utf-8",
    )

    def runner(_command: list[str], _cwd: Path, _timeout_s: int) -> dict[str, Any]:
        return {"returncode": 1, "stdout": "", "stderr": "", "timed_out": False}

    report = build_runtime_freeze_gate_report(
        config,
        fetch_json=_fetcher,
        command_runner=runner,
        pm2_provider=_pm2_rows,
        now=1000.0,
    )

    assert report["status"] == "verified"
    assert report["failed_checks"] == []
    assert report["non_blocking_failed_checks"] == [
        "shadow_profile_fresh",
        "shadow_refresh_ok",
    ]
    assert "Codex CLI MCP cancellation" in " ".join(report["warnings"])


def test_runtime_freeze_gate_downgrades_shadow_refresh_after_ready_artifact(
    tmp_path: Path,
) -> None:
    config = _config(tmp_path)
    _write_fixture_files(config.repo_root, config.codex_dir)

    def runner(_command: list[str], _cwd: Path, _timeout_s: int) -> dict[str, Any]:
        return {"returncode": 1, "stdout": "", "stderr": "", "timed_out": False}

    report = build_runtime_freeze_gate_report(
        config,
        fetch_json=_fetcher,
        command_runner=runner,
        pm2_provider=_pm2_rows,
        now=1000.0,
    )

    assert report["status"] == "verified"
    assert report["failed_checks"] == []
    assert report["non_blocking_failed_checks"] == ["shadow_refresh_ok"]
    assert "fresh ready evidence" in " ".join(report["warnings"])


def test_runtime_freeze_gate_blocks_for_forbidden_agentmemory_tool(tmp_path: Path) -> None:
    config = _config(tmp_path)
    _write_fixture_files(config.repo_root, config.codex_dir)

    def fetcher(url: str) -> dict[str, Any]:
        payload = _fetcher(url)
        if url.endswith("/capabilities"):
            payload["items"][0]["tools"].append({"name": "memory_save", "schema_hash": "save"})
        return payload

    report = build_runtime_freeze_gate_report(
        config,
        fetch_json=fetcher,
        command_runner=_runner,
        pm2_provider=_pm2_rows,
        now=1000.0,
    )

    assert report["status"] == "blocked"
    assert "agentmemory_forbidden_tools_absent" in report["failed_checks"]
