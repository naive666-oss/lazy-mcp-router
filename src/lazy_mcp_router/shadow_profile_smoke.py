from __future__ import annotations

import json
import os
import re
import subprocess
import time
import tomllib
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from lazy_mcp_router.clean_room_smoke import DEFAULT_REPO_ROOT, _default_runtime_probe
from lazy_mcp_router.gitmcp_smoke import gitmcp_smoke_prompt

DEFAULT_PROFILE_PATH = Path("/home/crazy/.codex/lazy-router-shadow.config.toml")
DEFAULT_ARTIFACT_PATH = DEFAULT_REPO_ROOT / "state" / "step10.13-shadow-profile-smoke.json"
DEFAULT_REFRESH_RECEIPT_PATH = (
    DEFAULT_REPO_ROOT / "state" / "step10.19-shadow-evidence-refresh.jsonl"
)
DEFAULT_PROFILE_NAME = "lazy-router-shadow"
REFRESH_RECEIPT_SCHEMA_VERSION = "lazy_mcp_router_shadow_evidence_refresh.v1"
SHADOW_SMOKE_STALE_AFTER_S = 24 * 60 * 60

CommandRunner = Callable[..., Any]
RuntimeProbe = Callable[[], dict[str, Any]]


@dataclass(frozen=True)
class ShadowProfileSmokeConfig:
    profile_path: Path = DEFAULT_PROFILE_PATH
    repo_root: Path = DEFAULT_REPO_ROOT
    artifact_path: Path = DEFAULT_ARTIFACT_PATH
    output_path: Path | None = None
    profile_name: str = DEFAULT_PROFILE_NAME
    timeout_s: int = 180
    prompt: str | None = None


@dataclass(frozen=True)
class ShadowProfileValidation:
    ok: bool
    server_names: list[str]
    failure_reason: str | None = None


def validate_shadow_profile(profile_path: Path = DEFAULT_PROFILE_PATH) -> ShadowProfileValidation:
    try:
        data = tomllib.loads(profile_path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return ShadowProfileValidation(
            ok=False,
            server_names=[],
            failure_reason=f"shadow profile missing: {profile_path}",
        )
    except tomllib.TOMLDecodeError:
        return ShadowProfileValidation(
            ok=False,
            server_names=[],
            failure_reason="shadow profile is not valid TOML",
        )

    servers = data.get("mcp_servers")
    if not isinstance(servers, dict):
        return ShadowProfileValidation(
            ok=False,
            server_names=[],
            failure_reason="shadow profile has no mcp_servers table",
        )
    server_names = sorted(str(name) for name in servers)
    direct_servers = [name for name in server_names if name != "lazy-mcp-router"]
    if direct_servers:
        return ShadowProfileValidation(
            ok=False,
            server_names=server_names,
            failure_reason=(
                "shadow profile contains direct MCP servers: " + ", ".join(direct_servers)
            ),
        )
    if "lazy-mcp-router" not in server_names:
        return ShadowProfileValidation(
            ok=False,
            server_names=server_names,
            failure_reason="shadow profile missing lazy-mcp-router server",
        )
    return ShadowProfileValidation(ok=True, server_names=server_names)


def build_codex_command(config: ShadowProfileSmokeConfig) -> list[str]:
    output_path = _output_path(config)
    return [
        "codex",
        "-a",
        "never",
        "exec",
        "-p",
        config.profile_name,
        "-s",
        "read-only",
        "-C",
        str(config.repo_root),
        "--skip-git-repo-check",
        "-o",
        str(output_path),
        config.prompt or gitmcp_smoke_prompt(),
    ]


def run_shadow_profile_smoke(
    config: ShadowProfileSmokeConfig | None = None,
    *,
    command_runner: CommandRunner | None = None,
    runtime_probe: RuntimeProbe | None = None,
) -> dict[str, Any]:
    config = config or ShadowProfileSmokeConfig()
    runner = command_runner or _default_command_runner
    probe = runtime_probe or _default_runtime_probe
    artifact_path = config.artifact_path
    artifact_path.parent.mkdir(parents=True, exist_ok=True)

    validation = validate_shadow_profile(config.profile_path)
    if not validation.ok:
        return _write_artifact(
            artifact_path,
            _artifact(
                config,
                validation,
                status="blocked",
                failure_reason=validation.failure_reason,
            ),
        )

    baseline = probe()
    command = build_codex_command(config)
    timed_out = False
    try:
        run_result = runner(command, timeout_s=config.timeout_s)
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        run_result = {
            "returncode": None,
            "stdout": exc.stdout or exc.output or "",
            "stderr": exc.stderr or "",
            "timed_out": True,
            "timeout_s": config.timeout_s,
        }
    smoke_result = _read_smoke_result(_output_path(config))
    postflight = probe()
    ok = bool(
        (_returncode(run_result) == 0 or timed_out)
        and smoke_result.get("error") is None
        and smoke_result.get("load_ok") is True
        and smoke_result.get("call_ok") is True
        and smoke_result.get("call_result_contains") is True
    )
    return _write_artifact(
        artifact_path,
        _artifact(
            config,
            validation,
            status="ok" if ok else "blocked",
            baseline=baseline,
            postflight=postflight,
            smoke_result=smoke_result,
            command=command,
            command_result=_run_result_summary(run_result),
            failure_reason=(
                None if ok else smoke_result.get("error") or "shadow profile smoke failed"
            ),
        ),
    )


def run_shadow_evidence_refresh(
    config: ShadowProfileSmokeConfig | None = None,
    *,
    receipt_path: Path | None = None,
    command_runner: CommandRunner | None = None,
    runtime_probe: RuntimeProbe | None = None,
    now: Callable[[], float] | None = None,
) -> dict[str, Any]:
    clock = now or time.time
    started = clock()
    config = config or ShadowProfileSmokeConfig()
    try:
        artifact = run_shadow_profile_smoke(
            config,
            command_runner=command_runner,
            runtime_probe=runtime_probe,
        )
    except Exception as exc:
        artifact = _refresh_exception_artifact(config, exc)
    finished = clock()
    receipt = _refresh_receipt(
        artifact,
        duration_ms=max(0, int((finished - started) * 1000)),
        now_ts=finished,
    )
    _append_receipt(receipt_path or DEFAULT_REFRESH_RECEIPT_PATH, receipt)
    return {"artifact": artifact, "receipt": receipt}


def main(argv: list[str] | None = None) -> int:
    _ = argv
    result = run_shadow_profile_smoke()
    print(json.dumps(result, ensure_ascii=False, sort_keys=True, indent=2))
    return 0 if result["status"] == "ok" else 1


def refresh_main(argv: list[str] | None = None) -> int:
    _ = argv
    result = run_shadow_evidence_refresh()
    print(json.dumps(result, ensure_ascii=False, sort_keys=True, indent=2))
    return 0 if result["receipt"]["status"] == "ok" else 1


def _output_path(config: ShadowProfileSmokeConfig) -> Path:
    return config.output_path or config.artifact_path.with_suffix(".codex-output.json")


def _default_command_runner(command: list[str], *, timeout_s: int) -> Any:
    return subprocess.run(
        command,
        check=False,
        capture_output=True,
        text=True,
        timeout=timeout_s,
        stdin=subprocess.DEVNULL,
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
            "call_result_contains": False,
            "error": f"invalid smoke output: {type(exc).__name__}",
        }


def _artifact(
    config: ShadowProfileSmokeConfig,
    validation: ShadowProfileValidation,
    *,
    status: str,
    failure_reason: str | None = None,
    baseline: dict[str, Any] | None = None,
    postflight: dict[str, Any] | None = None,
    smoke_result: dict[str, Any] | None = None,
    command: list[str] | None = None,
    command_result: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "step": "10.13",
        "status": status,
        "artifact_path": str(config.artifact_path),
        "profile_name": config.profile_name,
        "profile_path": str(config.profile_path),
        "profile_loaded": status == "ok",
        "profile_server_names": validation.server_names,
        "codex_version": _codex_version(),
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
            "timed_out": bool(run_result.get("timed_out")),
            "timeout_s": run_result.get("timeout_s"),
        }
    return {
        "returncode": getattr(run_result, "returncode", None),
        "stdout": _safe_text(getattr(run_result, "stdout", "")),
        "stderr": _safe_text(getattr(run_result, "stderr", "")),
        "timed_out": False,
        "timeout_s": None,
    }


def _returncode(run_result: Any) -> int | None:
    if isinstance(run_result, dict):
        return run_result.get("returncode")
    return getattr(run_result, "returncode", None)


def _safe_text(value: Any) -> str:
    text = str(value or "")
    for key in ("OPENAI_API_KEY", "API_KEY", "TOKEN", "SECRET", "PASSWORD"):
        secret = os.environ.get(key)
        if secret:
            text = text.replace(secret, "<redacted>")
    text = re.sub(r"sk-[A-Za-z0-9_*.-]{6,}", "<redacted-api-key>", text)
    return text[-4000:]


def _refresh_receipt(
    artifact: dict[str, Any],
    *,
    duration_ms: int,
    now_ts: float,
) -> dict[str, Any]:
    smoke = artifact.get("smoke_result") if isinstance(artifact.get("smoke_result"), dict) else {}
    postflight = artifact.get("postflight") if isinstance(artifact.get("postflight"), dict) else {}
    status = str(artifact.get("status") or "").strip().lower()
    load_ok = smoke.get("load_ok") is True
    call_ok = smoke.get("call_ok") is True
    call_result_contains = smoke.get("call_result_contains") is True
    router_status = _safe_optional_text(postflight.get("router_status"))
    doctor_status = _safe_optional_text(postflight.get("doctor_status"))
    extra_stdio_processes = _safe_int(postflight.get("extra_stdio_processes"))
    artifact_ts = artifact.get("ts")
    stale = (
        isinstance(artifact_ts, int | float)
        and not isinstance(artifact_ts, bool)
        and now_ts - float(artifact_ts) > SHADOW_SMOKE_STALE_AFTER_S
    )
    success = bool(
        status == "ok"
        and artifact.get("profile_loaded") is True
        and load_ok
        and call_ok
        and call_result_contains
        and router_status == "ok"
        and extra_stdio_processes == 0
        and not stale
    )
    proof_status = "fresh_success" if success else ("blocked" if status == "blocked" else "failed")
    readiness_status = (
        "ready" if success else ("blocked" if proof_status == "blocked" else "failed")
    )
    freshness_status = "stale" if stale else "fresh"
    failure_reason = (
        None
        if success
        else _safe_optional_text(
            artifact.get("failure_reason")
            or smoke.get("error")
            or _refresh_failure_reason(
                status=status,
                profile_loaded=artifact.get("profile_loaded") is True,
                load_ok=load_ok,
                call_ok=call_ok,
                call_result_contains=call_result_contains,
                router_status=router_status,
                extra_stdio_processes=extra_stdio_processes,
                stale=stale,
            )
        )
    )
    return {
        "schema_version": REFRESH_RECEIPT_SCHEMA_VERSION,
        "status": "ok" if success else "error",
        "ts": now_ts,
        "duration_ms": duration_ms,
        "artifact_path": str(
            DEFAULT_ARTIFACT_PATH if not artifact else artifact.get("artifact_path") or ""
        ),
        "proof_status": proof_status,
        "readiness_status": readiness_status,
        "freshness_status": freshness_status,
        "profile_name": _safe_optional_text(artifact.get("profile_name")),
        "backend_count": _safe_int(smoke.get("backend_count")),
        "load_ok": load_ok,
        "call_ok": call_ok,
        "call_result_contains": call_result_contains,
        "router_status": router_status,
        "doctor_status": doctor_status,
        "extra_stdio_processes": extra_stdio_processes,
        "failure_reason": failure_reason,
        "message": "shadow evidence refresh succeeded" if success else failure_reason,
    }


def _refresh_exception_artifact(
    config: ShadowProfileSmokeConfig,
    exc: Exception,
) -> dict[str, Any]:
    failure_reason = type(exc).__name__
    return {
        "step": "10.19",
        "status": "blocked",
        "artifact_path": str(config.artifact_path),
        "profile_name": config.profile_name,
        "profile_path": str(config.profile_path),
        "profile_loaded": False,
        "profile_server_names": [],
        "codex_version": None,
        "command": [],
        "command_result": {},
        "baseline": {},
        "postflight": {},
        "smoke_result": {},
        "failure_reason": failure_reason,
        "ts": time.time(),
    }


def _refresh_failure_reason(
    *,
    status: str,
    profile_loaded: bool,
    load_ok: bool,
    call_ok: bool,
    call_result_contains: bool,
    router_status: str | None,
    extra_stdio_processes: int,
    stale: bool,
) -> str:
    if status != "ok":
        return f"shadow smoke status is {status or 'unknown'}"
    if stale:
        return "shadow smoke artifact is stale"
    if not profile_loaded:
        return "shadow profile was not loaded"
    if not load_ok:
        return "router load_tool canary failed"
    if not call_ok:
        return "router call_tool canary failed"
    if not call_result_contains:
        return "router canary result did not contain expected proof text"
    if router_status != "ok":
        return f"router status is {router_status or 'unknown'}"
    if extra_stdio_processes > 0:
        return f"extra stdio processes detected: {extra_stdio_processes}"
    return "shadow evidence refresh failed"


def _safe_optional_text(value: Any) -> str | None:
    text = _safe_text(value).strip()
    return text or None


def _safe_int(value: Any) -> int:
    if isinstance(value, bool):
        return 0
    if isinstance(value, int | float):
        return int(value)
    return 0


def _append_receipt(path: Path, receipt: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(receipt, ensure_ascii=False, sort_keys=True) + "\n")


def _write_artifact(path: Path, payload: dict[str, Any]) -> dict[str, Any]:
    path.write_text(
        json.dumps(payload, ensure_ascii=False, sort_keys=True, indent=2),
        encoding="utf-8",
    )
    return payload


if __name__ == "__main__":
    raise SystemExit(main())
