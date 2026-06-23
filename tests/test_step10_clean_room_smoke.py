from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from lazy_mcp_router.clean_room_smoke import (
    CleanRoomSmokeConfig,
    build_codex_command,
    run_clean_room_smoke,
    write_clean_room_config,
)


def test_clean_room_config_contains_only_proxy_router_without_direct_flags(tmp_path: Path) -> None:
    codex_home = tmp_path / "codex-home"
    config = CleanRoomSmokeConfig(
        codex_home=codex_home,
        repo_root=Path("/home/crazy/lazy-mcp-router"),
    )

    config_path = write_clean_room_config(config)
    text = config_path.read_text(encoding="utf-8")

    assert config_path == codex_home / "config.toml"
    assert "[mcp_servers.lazy-mcp-router]" in text
    assert "http://127.0.0.1:7791" in text
    assert "--manifest" not in text
    assert "--codex-dir" not in text
    assert "--config" not in text
    assert "--no-npx-check" not in text
    assert "OPENAI_API_KEY" not in text
    assert "SECRET_VALUE" not in text


def test_codex_command_uses_isolated_home_without_ignore_user_config(tmp_path: Path) -> None:
    config = CleanRoomSmokeConfig(
        codex_home=tmp_path / "codex-home",
        repo_root=Path("/home/crazy/lazy-mcp-router"),
        output_path=tmp_path / "result.json",
    )

    command = build_codex_command(config)

    assert command[:4] == ["codex", "-a", "on-request", "exec"]
    assert "--ignore-user-config" not in command
    assert "--skip-git-repo-check" in command
    assert "-s" in command
    assert "read-only" in command
    assert "-o" in command
    assert str(config.output_path) in command


def test_missing_openai_api_key_writes_safe_blocked_artifact(tmp_path: Path, monkeypatch) -> None:
    artifact_path = tmp_path / "artifact.json"
    config = CleanRoomSmokeConfig(
        codex_home=tmp_path / "codex-home",
        repo_root=Path("/home/crazy/lazy-mcp-router"),
        artifact_path=artifact_path,
        auth_json_source=tmp_path / "missing-auth.json",
    )
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)

    result = run_clean_room_smoke(config, command_runner=_runner_must_not_run)
    artifact = json.loads(artifact_path.read_text(encoding="utf-8"))

    assert result["status"] == "blocked"
    assert artifact["status"] == "blocked"
    assert artifact["clean_room_mode"] == "isolated_codex_home"
    assert artifact["used_ignore_user_config"] is False
    assert artifact["failure_reason"] == "clean-room auth unavailable"
    assert "OPENAI_API_KEY" not in json.dumps(artifact.get("environment", {}))


def test_successful_runner_writes_smoke_artifact_with_postflight(
    tmp_path: Path, monkeypatch
) -> None:
    artifact_path = tmp_path / "artifact.json"
    output_path = tmp_path / "codex-output.json"
    config = CleanRoomSmokeConfig(
        codex_home=tmp_path / "codex-home",
        repo_root=Path("/home/crazy/lazy-mcp-router"),
        output_path=output_path,
        artifact_path=artifact_path,
    )
    monkeypatch.setenv("OPENAI_API_KEY", "SECRET_VALUE")

    result = run_clean_room_smoke(
        config,
        auth_initializer=_successful_auth,
        command_runner=_successful_runner(output_path),
        runtime_probe=_runtime_probe,
    )
    rendered = json.dumps(result, sort_keys=True)

    assert result["status"] == "ok"
    assert result["profile_loaded"] is False
    assert result["clean_room_mode"] == "isolated_codex_home"
    assert result["smoke_result"]["call_result_message"] == "codex-clean-room-home-smoke"
    assert result["baseline"]["receipt_count"] == 10
    assert result["postflight"]["receipt_count"] == 14
    assert result["postflight"]["backend_call_count"] == 4
    assert result["postflight"]["backend_pid"] == 123
    assert result["postflight"]["extra_stdio_processes"] == 0
    assert "SECRET_VALUE" not in rendered


def _runner_must_not_run(*_args: Any, **_kwargs: Any) -> Any:
    raise AssertionError("Codex command must not run when OPENAI_API_KEY is missing")


def _successful_auth(
    *, config: CleanRoomSmokeConfig, env: dict[str, str], timeout_s: int
) -> dict[str, Any]:
    assert config.codex_home is not None
    assert env["OPENAI_API_KEY"] == "SECRET_VALUE"
    assert timeout_s == 30
    return {
        "returncode": 0,
        "stdout": "Logged in using an API key - sk-test***",
        "stderr": "",
        "auth_mode": "api_key_login",
    }


def _successful_runner(output_path: Path):
    def run(_command: list[str], *, env: dict[str, str], timeout_s: int) -> Any:
        assert env["CODEX_HOME"]
        assert env["OPENAI_API_KEY"] == "SECRET_VALUE"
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
                    "backend_count": 1,
                    "first_tool_id": "synthetic::canary::echo@abc",
                    "load_ok": True,
                    "call_ok": True,
                    "call_result_message": "codex-clean-room-home-smoke",
                    "error": None,
                }
            ),
            encoding="utf-8",
        )
        return {"returncode": 0, "stdout": "", "stderr": ""}

    return run


def _runtime_probe() -> dict[str, Any]:
    calls = getattr(_runtime_probe, "calls", 0)
    _runtime_probe.calls = calls + 1
    return {
        "receipt_count": 10 + (4 if calls else 0),
        "backend_call_count": 3 + (1 if calls else 0),
        "backend_pid": 123,
        "extra_stdio_processes": 0,
        "pm2_daemon_count": 1,
        "router_status": "ok",
        "doctor_status": "ok",
    }
