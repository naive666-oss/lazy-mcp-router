from __future__ import annotations

import json
import os
import re
import subprocess
import tempfile
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.request import urlopen

DEFAULT_REPO_ROOT = Path("/home/crazy/lazy-mcp-router")
DEFAULT_AUTH_JSON_SOURCE = Path("/home/crazy/.codex/auth.json")
DEFAULT_ARTIFACT_PATH = DEFAULT_REPO_ROOT / "state" / "step10.10.5-clean-room-smoke.json"
DEFAULT_PROXY_URL = "http://127.0.0.1:7791"
SMOKE_MESSAGE = "codex-clean-room-home-smoke"

CommandRunner = Callable[[list[str]], Any]
RuntimeProbe = Callable[[], dict[str, Any]]


@dataclass(frozen=True)
class CleanRoomSmokeConfig:
    codex_home: Path | None = None
    repo_root: Path = DEFAULT_REPO_ROOT
    output_path: Path | None = None
    artifact_path: Path = DEFAULT_ARTIFACT_PATH
    auth_json_source: Path | None = DEFAULT_AUTH_JSON_SOURCE
    proxy_url: str = DEFAULT_PROXY_URL
    caller: str = "codex-mcp-clean-room-home"
    timeout_s: int = 120
    step: str = "10.10.5"
    prompt: str | None = None


def write_clean_room_config(config: CleanRoomSmokeConfig) -> Path:
    codex_home = _codex_home(config)
    codex_home.mkdir(parents=True, exist_ok=True)
    config_path = codex_home / "config.toml"
    config_path.write_text(
        "\n".join(
            [
                'model = "gpt-5.5"',
                'model_provider = "openai"',
                'approval_policy = "on-request"',
                'approvals_reviewer = "guardian_subagent"',
                'sandbox_mode = "workspace-write"',
                "",
                f'[projects."{config.repo_root}"]',
                'trust_level = "trusted"',
                "",
                "[mcp_servers.lazy-mcp-router]",
                f'command = "{config.repo_root}/.venv/bin/python"',
                "args = [",
                '  "-m",',
                '  "lazy_mcp_router.mcp_server",',
                '  "--proxy-url",',
                f'  "{config.proxy_url}",',
                '  "--proxy-timeout-s",',
                '  "10",',
                '  "--caller",',
                f'  "{config.caller}",',
                "]",
                "",
                "[mcp_servers.lazy-mcp-router.env]",
                f'PYTHONPATH = "{config.repo_root}/src"',
                "",
            ]
        ),
        encoding="utf-8",
    )
    return config_path


def build_codex_command(config: CleanRoomSmokeConfig) -> list[str]:
    output_path = _output_path(config)
    return [
        "codex",
        "-a",
        "on-request",
        "exec",
        "-s",
        "read-only",
        "-C",
        str(config.repo_root),
        "--skip-git-repo-check",
        "-o",
        str(output_path),
        _smoke_prompt(config),
    ]


def run_clean_room_smoke(
    config: CleanRoomSmokeConfig | None = None,
    *,
    command_runner: Callable[..., Any] | None = None,
    auth_initializer: Callable[..., Any] | None = None,
    runtime_probe: RuntimeProbe | None = None,
) -> dict[str, Any]:
    config = config or CleanRoomSmokeConfig()
    runner = command_runner or _default_command_runner
    initialize_auth = auth_initializer or _login_with_api_key
    probe = runtime_probe or _default_runtime_probe
    artifact_path = config.artifact_path
    artifact_path.parent.mkdir(parents=True, exist_ok=True)

    codex_home_cm = (
        tempfile.TemporaryDirectory(prefix="lazy-router-codex-home-")
        if config.codex_home is None
        else None
    )
    try:
        if codex_home_cm is not None:
            config = CleanRoomSmokeConfig(
                codex_home=Path(codex_home_cm.name),
                repo_root=config.repo_root,
                output_path=config.output_path,
                artifact_path=config.artifact_path,
                auth_json_source=config.auth_json_source,
                proxy_url=config.proxy_url,
                caller=config.caller,
                timeout_s=config.timeout_s,
                step=config.step,
                prompt=config.prompt,
            )
        write_clean_room_config(config)
        env = os.environ.copy()
        env["CODEX_HOME"] = str(_codex_home(config))
        auth_result = initialize_auth(config=config, env=env, timeout_s=30)
        if _returncode(auth_result) != 0:
            return _write_artifact(
                artifact_path,
                _artifact(
                    config,
                    status="blocked",
                    command_result={"auth": _run_result_summary(auth_result)},
                    auth_mode=_auth_mode(auth_result),
                    failure_reason=_auth_failure_reason(auth_result),
                ),
            )
        baseline = probe()
        command = build_codex_command(config)
        run_result = runner(command, env=env, timeout_s=config.timeout_s)
        smoke_result = _read_smoke_result(_output_path(config))
        postflight = probe()
        ok = bool(
            _returncode(run_result) == 0
            and smoke_result.get("error") is None
            and smoke_result.get("call_ok") is True
        )
        return _write_artifact(
            artifact_path,
            _artifact(
                config,
                status="ok" if ok else "blocked",
                baseline=baseline,
                postflight=postflight,
                smoke_result=smoke_result,
                command=command,
                command_result=_run_result_summary(run_result),
                auth_mode=_auth_mode(auth_result),
                failure_reason=None if ok else smoke_result.get("error") or "codex smoke failed",
            ),
        )
    finally:
        if codex_home_cm is not None:
            codex_home_cm.cleanup()


def main(argv: list[str] | None = None) -> int:
    config = CleanRoomSmokeConfig()
    result = run_clean_room_smoke(config)
    print(json.dumps(result, ensure_ascii=False, sort_keys=True, indent=2))
    return 0 if result["status"] == "ok" else 1


def _codex_home(config: CleanRoomSmokeConfig) -> Path:
    return config.codex_home or Path(tempfile.mkdtemp(prefix="lazy-router-codex-home-"))


def _output_path(config: CleanRoomSmokeConfig) -> Path:
    return config.output_path or config.artifact_path.with_suffix(".codex-output.json")


def _smoke_prompt(config: CleanRoomSmokeConfig) -> str:
    if config.prompt:
        return config.prompt
    return (
        "Use only the MCP server named lazy-mcp-router. First enumerate the tools it exposes. "
        'Then call list_backends, search_tools with query "echo", load_tool for the first '
        f"returned tool_id, and call_tool for that tool_id with arguments "
        f'{{"message":"{SMOKE_MESSAGE}"}}. '
        "Return compact JSON only with keys visible_router_tools, backend_count, first_tool_id, "
        "load_ok, call_ok, call_result_message, error."
    )


def _default_command_runner(command: list[str], *, env: dict[str, str], timeout_s: int) -> Any:
    return subprocess.run(
        command,
        check=False,
        capture_output=True,
        text=True,
        env=env,
        timeout=timeout_s,
        stdin=subprocess.DEVNULL,
    )


def _login_with_api_key(
    *, config: CleanRoomSmokeConfig, env: dict[str, str], timeout_s: int
) -> Any:
    if config.auth_json_source and config.auth_json_source.exists():
        target = _codex_home(config) / "auth.json"
        if target.exists() or target.is_symlink():
            target.unlink()
        target.symlink_to(config.auth_json_source)
        return {"returncode": 0, "stdout": "", "stderr": "", "auth_mode": "chatgpt_auth_symlink"}
    if not env.get("OPENAI_API_KEY"):
        return {
            "returncode": 1,
            "stdout": "",
            "stderr": "OPENAI_API_KEY missing and auth.json source unavailable",
            "auth_mode": "unavailable",
        }
    return subprocess.run(
        ["codex", "login", "--with-api-key"],
        input=env["OPENAI_API_KEY"],
        check=False,
        capture_output=True,
        text=True,
        env=env,
        timeout=timeout_s,
    )


def _default_runtime_probe() -> dict[str, Any]:
    status = _json_url("http://127.0.0.1:7791/status")
    backends = _json_url("http://127.0.0.1:7791/backends")
    doctor = _json_url("http://127.0.0.1:7781/api/doctor")
    backend = (backends.get("items") or [{}])[0]
    process_rows = _process_rows()
    return {
        "router_status": status.get("router_status"),
        "doctor_status": doctor.get("status"),
        "receipt_count": status.get("receipt_count"),
        "backend_call_count": backend.get("call_count"),
        "backend_pid": backend.get("pid"),
        "backends_by_id": {
            str(item.get("backend_id")): {
                "state": item.get("state"),
                "pid": item.get("pid"),
                "startup_ms": item.get("startup_ms"),
                "call_count": item.get("call_count"),
                "failure_count": item.get("failure_count"),
                "failure_reason": item.get("failure_reason"),
            }
            for item in backends.get("items", [])
            if item.get("backend_id")
        },
        "extra_stdio_processes": _extra_stdio_processes(process_rows),
        "pm2_daemon_count": sum("PM2 v" in row for row in process_rows),
    }


def _json_url(url: str) -> dict[str, Any]:
    try:
        with urlopen(url, timeout=10) as response:
            return json.loads(response.read().decode("utf-8"))
    except Exception:
        result = subprocess.run(
            ["curl", "-fsS", url],
            check=False,
            capture_output=True,
            text=True,
            timeout=10,
            stdin=subprocess.DEVNULL,
        )
        if result.returncode != 0:
            raise
        return json.loads(result.stdout)


def _process_rows() -> list[str]:
    result = subprocess.run(
        ["ps", "-eo", "pid,ppid,cmd"],
        check=False,
        capture_output=True,
        text=True,
    )
    return result.stdout.splitlines()


def _extra_stdio_processes(rows: list[str]) -> int:
    return sum(
        "lazy_mcp_router.mcp_server" in row and "lazy-mcp-router-http" not in row for row in rows
    )


def _read_smoke_result(output_path: Path) -> dict[str, Any]:
    try:
        return json.loads(output_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return {
            "visible_router_tools": [],
            "backend_count": None,
            "first_tool_id": None,
            "load_ok": False,
            "call_ok": False,
            "call_result_message": None,
            "error": f"invalid smoke output: {type(exc).__name__}",
        }


def _returncode(run_result: Any) -> int | None:
    if isinstance(run_result, dict):
        return run_result.get("returncode")
    return getattr(run_result, "returncode", None)


def _auth_mode(run_result: Any) -> str | None:
    if isinstance(run_result, dict):
        return run_result.get("auth_mode")
    return "api_key_login"


def _auth_failure_reason(run_result: Any) -> str:
    if _auth_mode(run_result) == "unavailable":
        return "clean-room auth unavailable"
    return "codex login --with-api-key failed"


def _artifact(
    config: CleanRoomSmokeConfig,
    *,
    status: str,
    failure_reason: str | None = None,
    baseline: dict[str, Any] | None = None,
    postflight: dict[str, Any] | None = None,
    smoke_result: dict[str, Any] | None = None,
    command: list[str] | None = None,
    command_result: dict[str, Any] | None = None,
    auth_mode: str | None = None,
) -> dict[str, Any]:
    return {
        "step": config.step,
        "status": status,
        "clean_room_mode": "isolated_codex_home",
        "used_ignore_user_config": False,
        "codex_version": _codex_version(),
        "profile_loaded": False,
        "auth_mode": auth_mode,
        "codex_home": str(_codex_home(config)),
        "command": command or [],
        "command_result": command_result or {},
        "baseline": baseline or {},
        "postflight": postflight or {},
        "smoke_result": smoke_result or {},
        "failure_reason": failure_reason,
        "ts": time.time(),
    }


def _codex_version() -> str | None:
    result = subprocess.run(["codex", "--version"], check=False, capture_output=True, text=True)
    text = result.stdout.strip() or result.stderr.strip()
    return text or None


def _run_result_summary(run_result: Any) -> dict[str, Any]:
    if isinstance(run_result, dict):
        return {
            "returncode": run_result.get("returncode"),
            "stdout": _safe_text(run_result.get("stdout")),
            "stderr": _safe_text(run_result.get("stderr")),
        }
    return {
        "returncode": getattr(run_result, "returncode", None),
        "stdout": _safe_text(getattr(run_result, "stdout", "")),
        "stderr": _safe_text(getattr(run_result, "stderr", "")),
    }


def _safe_text(value: Any) -> str:
    text = str(value or "")
    for key in ("OPENAI_API_KEY", "API_KEY", "TOKEN", "SECRET", "PASSWORD"):
        text = text.replace(os.environ.get(key, ""), "<redacted>") if os.environ.get(key) else text
    text = re.sub(r"sk-[A-Za-z0-9_*.-]{6,}", "<redacted-api-key>", text)
    return text[-4000:]


def _write_artifact(path: Path, payload: dict[str, Any]) -> dict[str, Any]:
    path.write_text(
        json.dumps(payload, ensure_ascii=False, sort_keys=True, indent=2),
        encoding="utf-8",
    )
    return payload


if __name__ == "__main__":
    raise SystemExit(main())
