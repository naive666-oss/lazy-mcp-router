from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

from lazy_mcp_router.shadow_profile_smoke import (
    ShadowProfileSmokeConfig,
    build_codex_command,
    run_shadow_evidence_refresh,
    run_shadow_profile_smoke,
    validate_shadow_profile,
)

ROUTER_ONLY_PROFILE = """
[mcp_servers.lazy-mcp-router]
command = "/home/crazy/lazy-mcp-router/.venv/bin/python"
args = [
  "-m",
  "lazy_mcp_router.mcp_server",
  "--proxy-url",
  "http://127.0.0.1:7791",
  "--caller",
  "codex-mcp-shadow",
]

[mcp_servers.lazy-mcp-router.env]
PYTHONPATH = "/home/crazy/lazy-mcp-router/src"
"""


POLLUTED_PROFILE = """
[mcp_servers.lazy-mcp-router]
command = "/home/crazy/lazy-mcp-router/.venv/bin/python"
args = ["-m", "lazy_mcp_router.mcp_server"]

[mcp_servers.git-mcp]
url = "https://gitmcp.io/docs"
"""


def test_validate_shadow_profile_accepts_router_only_profile(tmp_path: Path) -> None:
    profile_path = tmp_path / "lazy-router-shadow.config.toml"
    profile_path.write_text(ROUTER_ONLY_PROFILE, encoding="utf-8")

    result = validate_shadow_profile(profile_path)

    assert result.ok is True
    assert result.server_names == ["lazy-mcp-router"]
    assert result.failure_reason is None


def test_validate_shadow_profile_blocks_direct_mcp_pollution(tmp_path: Path) -> None:
    profile_path = tmp_path / "lazy-router-shadow.config.toml"
    profile_path.write_text(POLLUTED_PROFILE, encoding="utf-8")

    result = validate_shadow_profile(profile_path)

    assert result.ok is False
    assert result.server_names == ["git-mcp", "lazy-mcp-router"]
    assert result.failure_reason == "shadow profile contains direct MCP servers: git-mcp"


def test_build_codex_command_uses_persistent_shadow_profile(tmp_path: Path) -> None:
    config = ShadowProfileSmokeConfig(
        repo_root=Path("/home/crazy/lazy-mcp-router"),
        output_path=tmp_path / "codex-output.json",
    )

    command = build_codex_command(config)

    assert command[:5] == ["codex", "-a", "never", "exec", "-p"]
    assert "lazy-router-shadow" in command
    assert "--ignore-user-config" not in command
    assert "--skip-git-repo-check" in command
    assert "-s" in command
    assert "read-only" in command
    assert "-o" in command
    assert str(config.output_path) in command


def test_successful_shadow_profile_smoke_writes_artifact(tmp_path: Path, monkeypatch) -> None:
    profile_path = tmp_path / "lazy-router-shadow.config.toml"
    artifact_path = tmp_path / "artifact.json"
    output_path = tmp_path / "codex-output.json"
    profile_path.write_text(ROUTER_ONLY_PROFILE, encoding="utf-8")
    monkeypatch.setenv("OPENAI_API_KEY", "SECRET_VALUE")
    config = ShadowProfileSmokeConfig(
        profile_path=profile_path,
        artifact_path=artifact_path,
        output_path=output_path,
        timeout_s=120,
    )

    result = run_shadow_profile_smoke(
        config,
        command_runner=_successful_runner(output_path),
        runtime_probe=_runtime_probe,
    )
    artifact = json.loads(artifact_path.read_text(encoding="utf-8"))
    rendered = json.dumps(artifact, sort_keys=True)

    assert result["status"] == "ok"
    assert artifact["step"] == "10.13"
    assert artifact["profile_loaded"] is True
    assert artifact["profile_name"] == "lazy-router-shadow"
    assert artifact["profile_server_names"] == ["lazy-mcp-router"]
    assert artifact["smoke_result"]["visible_router_tools"] == [
        "list_backends",
        "search_tools",
        "load_tool",
        "call_tool",
    ]
    assert artifact["smoke_result"]["backend_count"] == 2
    assert artifact["smoke_result"]["first_tool_id"].startswith("repo-ops::git-mcp::")
    assert artifact["smoke_result"]["load_ok"] is True
    assert artifact["smoke_result"]["call_ok"] is True
    assert artifact["smoke_result"]["call_result_contains"] is True
    assert artifact["baseline"]["router_status"] == "ok"
    assert artifact["postflight"]["doctor_status"] == "ok"
    assert artifact["postflight"]["extra_stdio_processes"] == 0
    assert "SECRET_VALUE" not in rendered


def test_polluted_shadow_profile_blocks_before_codex_runs(tmp_path: Path) -> None:
    profile_path = tmp_path / "lazy-router-shadow.config.toml"
    artifact_path = tmp_path / "artifact.json"
    profile_path.write_text(POLLUTED_PROFILE, encoding="utf-8")
    config = ShadowProfileSmokeConfig(profile_path=profile_path, artifact_path=artifact_path)

    result = run_shadow_profile_smoke(config, command_runner=_runner_must_not_run)

    assert result["status"] == "blocked"
    assert result["profile_loaded"] is False
    assert result["failure_reason"] == "shadow profile contains direct MCP servers: git-mcp"
    assert result["command"] == []


def test_shadow_evidence_refresh_appends_ok_receipt(tmp_path: Path, monkeypatch) -> None:
    profile_path = tmp_path / "lazy-router-shadow.config.toml"
    artifact_path = tmp_path / "artifact.json"
    output_path = tmp_path / "codex-output.json"
    receipt_path = tmp_path / "step10.19-shadow-evidence-refresh.jsonl"
    profile_path.write_text(ROUTER_ONLY_PROFILE, encoding="utf-8")
    monkeypatch.setenv("OPENAI_API_KEY", "SECRET_VALUE")
    config = ShadowProfileSmokeConfig(
        profile_path=profile_path,
        artifact_path=artifact_path,
        output_path=output_path,
        timeout_s=120,
    )

    result = run_shadow_evidence_refresh(
        config,
        receipt_path=receipt_path,
        command_runner=_successful_runner(output_path),
        runtime_probe=_runtime_probe_ok,
        now=lambda: 2000.0,
    )
    receipts = [json.loads(line) for line in receipt_path.read_text(encoding="utf-8").splitlines()]
    rendered = json.dumps(result, sort_keys=True) + receipt_path.read_text(encoding="utf-8")

    assert result["receipt"]["schema_version"] == "lazy_mcp_router_shadow_evidence_refresh.v1"
    assert result["receipt"]["status"] == "ok"
    assert result["receipt"]["artifact_path"] == str(artifact_path)
    assert result["receipt"]["proof_status"] == "fresh_success"
    assert result["receipt"]["readiness_status"] == "ready"
    assert result["receipt"]["freshness_status"] == "fresh"
    assert result["receipt"]["profile_name"] == "lazy-router-shadow"
    assert result["receipt"]["backend_count"] == 2
    assert result["receipt"]["load_ok"] is True
    assert result["receipt"]["call_ok"] is True
    assert result["receipt"]["call_result_contains"] is True
    assert result["receipt"]["router_status"] == "ok"
    assert result["receipt"]["doctor_status"] == "ok"
    assert result["receipt"]["extra_stdio_processes"] == 0
    assert result["receipt"]["failure_reason"] is None
    assert result["receipt"]["message"] == "shadow evidence refresh succeeded"
    assert result["receipt"]["duration_ms"] >= 0
    assert receipts == [result["receipt"]]
    assert "SECRET_VALUE" not in rendered


def test_shadow_evidence_refresh_appends_error_receipt_for_blocked_profile(tmp_path: Path) -> None:
    profile_path = tmp_path / "lazy-router-shadow.config.toml"
    artifact_path = tmp_path / "artifact.json"
    receipt_path = tmp_path / "step10.19-shadow-evidence-refresh.jsonl"
    profile_path.write_text(POLLUTED_PROFILE, encoding="utf-8")
    config = ShadowProfileSmokeConfig(profile_path=profile_path, artifact_path=artifact_path)

    result = run_shadow_evidence_refresh(
        config,
        receipt_path=receipt_path,
        command_runner=_runner_must_not_run,
        now=lambda: 3000.0,
    )
    receipt = json.loads(receipt_path.read_text(encoding="utf-8"))

    assert result["artifact"]["status"] == "blocked"
    assert receipt["status"] == "error"
    assert receipt["proof_status"] == "blocked"
    assert receipt["readiness_status"] == "blocked"
    assert receipt["failure_reason"] == "shadow profile contains direct MCP servers: git-mcp"
    assert receipt["message"] == "shadow profile contains direct MCP servers: git-mcp"


def test_shadow_evidence_refresh_appends_error_receipt_when_probe_raises(tmp_path: Path) -> None:
    profile_path = tmp_path / "lazy-router-shadow.config.toml"
    artifact_path = tmp_path / "artifact.json"
    receipt_path = tmp_path / "step10.19-shadow-evidence-refresh.jsonl"
    profile_path.write_text(ROUTER_ONLY_PROFILE, encoding="utf-8")
    config = ShadowProfileSmokeConfig(profile_path=profile_path, artifact_path=artifact_path)

    result = run_shadow_evidence_refresh(
        config,
        receipt_path=receipt_path,
        command_runner=_runner_must_not_run,
        runtime_probe=_probe_raises_permission,
        now=lambda: 4000.0,
    )
    receipt = json.loads(receipt_path.read_text(encoding="utf-8"))

    assert result["artifact"]["status"] == "blocked"
    assert receipt["status"] == "error"
    assert receipt["proof_status"] == "blocked"
    assert receipt["readiness_status"] == "blocked"
    assert receipt["artifact_path"] == str(artifact_path)
    assert receipt["message"] == "PermissionError"


def test_shadow_evidence_refresh_accepts_timeout_after_valid_codex_output(tmp_path: Path) -> None:
    profile_path = tmp_path / "lazy-router-shadow.config.toml"
    artifact_path = tmp_path / "artifact.json"
    output_path = tmp_path / "codex-output.json"
    receipt_path = tmp_path / "step10.19-shadow-evidence-refresh.jsonl"
    profile_path.write_text(ROUTER_ONLY_PROFILE, encoding="utf-8")
    config = ShadowProfileSmokeConfig(
        profile_path=profile_path,
        artifact_path=artifact_path,
        output_path=output_path,
        timeout_s=120,
    )

    result = run_shadow_evidence_refresh(
        config,
        receipt_path=receipt_path,
        command_runner=_timeout_after_valid_output(output_path),
        runtime_probe=_runtime_probe_ok,
        now=lambda: 5000.0,
    )
    artifact = json.loads(artifact_path.read_text(encoding="utf-8"))
    receipt = json.loads(receipt_path.read_text(encoding="utf-8"))

    assert artifact["status"] == "ok"
    assert artifact["command_result"]["timed_out"] is True
    assert artifact["smoke_result"]["call_result_contains"] is True
    assert result["receipt"]["status"] == "ok"
    assert receipt["proof_status"] == "fresh_success"


def test_step10_19_script_uses_shadow_evidence_refresh_entrypoint() -> None:
    script = Path("scripts/step10_19_refresh_shadow_evidence")

    text = script.read_text(encoding="utf-8")

    assert "lazy_mcp_router.shadow_profile_smoke" in text
    assert "refresh_main" in text


def _runner_must_not_run(*_args: Any, **_kwargs: Any) -> Any:
    raise AssertionError("Codex command must not run for invalid shadow profile")


def _probe_raises_permission() -> dict[str, Any]:
    raise PermissionError("socket blocked by sandbox")


def _successful_runner(output_path: Path):
    def run(command: list[str], *, timeout_s: int) -> Any:
        assert command[:5] == ["codex", "-a", "never", "exec", "-p"]
        assert "lazy-router-shadow" in command
        assert timeout_s == 120
        output_path.write_text(
            json.dumps(
                {
                    "visible_router_tools": [
                        "list_backends",
                        "search_tools",
                        "load_tool",
                        "call_tool",
                    ],
                    "backend_count": 2,
                    "first_tool_id": "repo-ops::git-mcp::fetch_generic_url_content@abc",
                    "load_ok": True,
                    "call_ok": True,
                    "call_result_contains": True,
                    "error": None,
                }
            ),
            encoding="utf-8",
        )
        return {
            "returncode": 0,
            "stdout": "ran with SECRET_VALUE",
            "stderr": "",
        }

    return run


def _timeout_after_valid_output(output_path: Path):
    def run(command: list[str], *, timeout_s: int) -> Any:
        output_path.write_text(
            json.dumps(
                {
                    "visible_router_tools": [
                        "list_backends",
                        "search_tools",
                        "load_tool",
                        "call_tool",
                    ],
                    "backend_count": 2,
                    "first_tool_id": "repo-ops::git-mcp::fetch_generic_url_content@abc",
                    "load_ok": True,
                    "call_ok": True,
                    "call_result_contains": True,
                    "error": None,
                }
            ),
            encoding="utf-8",
        )
        raise subprocess.TimeoutExpired(command, timeout_s, output="", stderr="timeout")

    return run


def _runtime_probe() -> dict[str, Any]:
    calls = getattr(_runtime_probe, "calls", 0)
    _runtime_probe.calls = calls + 1
    return {
        "router_status": "ok",
        "doctor_status": "ok",
        "receipt_count": 35 + calls,
        "backend_call_count": 3 + calls,
        "backend_pid": 123,
        "extra_stdio_processes": 0,
        "pm2_daemon_count": 1,
        "backends_by_id": {
            "repo-ops::git-mcp": {
                "state": "HOT",
                "pid": 123,
                "startup_ms": 4204,
                "call_count": 3 + calls,
                "failure_count": 0,
                "failure_reason": None,
            }
        },
    }


def _runtime_probe_ok() -> dict[str, Any]:
    return {
        "router_status": "ok",
        "doctor_status": "ok",
        "receipt_count": 35,
        "backend_call_count": 3,
        "backend_pid": 123,
        "extra_stdio_processes": 0,
        "pm2_daemon_count": 1,
        "backends_by_id": {
            "repo-ops::git-mcp": {
                "state": "HOT",
                "pid": 123,
                "startup_ms": 4204,
                "call_count": 3,
                "failure_count": 0,
                "failure_reason": None,
            }
        },
    }
