from __future__ import annotations

import json
import re
import time
import tomllib
from pathlib import Path
from typing import Any
from urllib.error import URLError
from urllib.request import Request, urlopen

from lazy_mcp_router.models import BackendConfig, BackendProtocol
from lazy_mcp_router.router import LazyMcpRouter

AGENTMEMORY_SMOKE_SCHEMA_VERSION = "lazy_mcp_router_agentmemory_smoke.v1"
DEFAULT_AGENTMEMORY_SMOKE_PATH = Path("state/step10.22-agentmemory-smoke.json")
READ_TOOL_DENY_RE = re.compile(
    r"(save|write|delete|remove|update|import|export|clear|reset|create|store|upsert)",
    re.I,
)


def run_agentmemory_smoke(
    *,
    codex_dir: Path | None = None,
    output_path: Path | None = None,
    startup_timeout_s: float = 90.0,
    now: float | None = None,
    write: bool = False,
) -> dict[str, Any]:
    started = time.time()
    output = output_path or DEFAULT_AGENTMEMORY_SMOKE_PATH
    entry: dict[str, Any] | None = None
    try:
        entry = _load_agentmemory_entry(codex_dir)
        health = _probe_full_server(entry["env"].get("AGENTMEMORY_URL"))
        backend = BackendConfig(
            profile="default",
            server="agentmemory",
            protocol=BackendProtocol.MCP_STDIO,
            command=entry["command"],
            env=entry["env"],
            env_allowlist=set(entry["env"]),
            required_env=set(entry["env"]),
            allowed_tools=set(),
            allow_unknown_tools=False,
            allow_write_tools=False,
            startup_timeout_s=startup_timeout_s,
            call_timeout_s=10,
            idle_ttl_s=5,
        )
        router = LazyMcpRouter([backend])
        try:
            load = router.load_server(backend.backend_id)
            tools = router.supervisor.cached_tools(backend.backend_id)
        finally:
            router.close()
        read_tools, denied_tools = _classify_tools([tool.name for tool in tools])
        status = "ready" if health["ok"] else "fallback_core"
        report = {
            "schema_version": AGENTMEMORY_SMOKE_SCHEMA_VERSION,
            "ok": True,
            "status": status,
            "ts": time.time() if now is None else now,
            "duration_ms": int((time.time() - started) * 1000),
            "output_path": str(output),
            "backend_id": backend.backend_id,
            "command_name": Path(entry["command"][0]).name if entry["command"] else None,
            "args_count": max(0, len(entry["command"]) - 1),
            "env_keys": sorted(entry["env"]),
            "full_server_health": health,
            "tool_count": load["tool_count"],
            "read_tool_count": len(read_tools),
            "read_tools": read_tools,
            "denied_tools": denied_tools,
            "failure_reason": None,
        }
    except Exception as exc:
        report = {
            "schema_version": AGENTMEMORY_SMOKE_SCHEMA_VERSION,
            "ok": False,
            "status": "blocked",
            "ts": time.time() if now is None else now,
            "duration_ms": int((time.time() - started) * 1000),
            "output_path": str(output),
            "backend_id": "default::agentmemory",
            "command_name": Path(entry["command"][0]).name
            if entry and entry.get("command")
            else None,
            "args_count": max(0, len(entry["command"]) - 1)
            if entry and entry.get("command")
            else 0,
            "env_keys": sorted(entry["env"])
            if entry and isinstance(entry.get("env"), dict)
            else [],
            "full_server_health": {"ok": False, "url": None, "error": None},
            "tool_count": 0,
            "read_tool_count": 0,
            "read_tools": [],
            "denied_tools": [],
            "failure_reason": _safe_failure(exc),
        }
    if write:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(
            json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
    return report


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(prog="step10_22_agentmemory_smoke")
    parser.add_argument("--codex-dir")
    parser.add_argument("--output", default=str(DEFAULT_AGENTMEMORY_SMOKE_PATH))
    parser.add_argument("--startup-timeout-s", type=float, default=90.0)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--pretty", action="store_true")
    args = parser.parse_args(argv)
    report = run_agentmemory_smoke(
        codex_dir=Path(args.codex_dir) if args.codex_dir else None,
        output_path=Path(args.output),
        startup_timeout_s=args.startup_timeout_s,
        write=not args.dry_run,
    )
    print(
        json.dumps(
            report,
            ensure_ascii=False,
            sort_keys=True,
            indent=2 if args.pretty else None,
            separators=None if args.pretty else (",", ":"),
        )
    )
    return 0 if report["ok"] else 1


def _load_agentmemory_entry(codex_dir: Path | None) -> dict[str, Any]:
    root = codex_dir or (Path.home() / ".codex")
    path = root / "config.toml"
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    servers = data.get("mcp_servers") if isinstance(data, dict) else {}
    cfg = servers.get("agentmemory") if isinstance(servers, dict) else None
    if not isinstance(cfg, dict):
        raise RuntimeError("agentmemory mcp server not found")
    command = cfg.get("command")
    if not command:
        raise RuntimeError("agentmemory command missing")
    args = cfg.get("args") if isinstance(cfg.get("args"), list) else []
    env = cfg.get("env") if isinstance(cfg.get("env"), dict) else {}
    return {
        "command": [str(command), *[str(item) for item in args]],
        "env": {str(key): str(value) for key, value in env.items()},
    }


def _probe_full_server(url: str | None) -> dict[str, Any]:
    if not url:
        return {"ok": False, "url": None, "error": "missing_url"}
    target = f"{url.rstrip('/')}/health"
    request = Request(target, headers={"Accept": "application/json"})
    try:
        with urlopen(request, timeout=0.75) as response:
            response.read()
            return {"ok": 200 <= response.status < 300, "url": url, "error": None}
    except URLError as exc:
        return {"ok": False, "url": url, "error": type(exc.reason).__name__}
    except Exception as exc:
        return {"ok": False, "url": url, "error": type(exc).__name__}


def _classify_tools(names: list[str]) -> tuple[list[str], list[str]]:
    read_tools = []
    denied_tools = []
    for name in sorted({str(item) for item in names}):
        if READ_TOOL_DENY_RE.search(name):
            denied_tools.append(name)
        else:
            read_tools.append(name)
    return read_tools, denied_tools


def _safe_failure(exc: Exception) -> str:
    return str(type(exc).__name__)


if __name__ == "__main__":
    raise SystemExit(main())
