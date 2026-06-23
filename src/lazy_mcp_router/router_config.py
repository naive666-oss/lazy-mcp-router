from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

DEFAULT_ROUTER_CONFIG = Path("router.config.toml")


@dataclass(frozen=True)
class RouterBackendSettings:
    enabled: bool = False
    runtime_enabled: bool = False
    runtime_fingerprint: str | None = None
    allowed_tools: set[str] = field(default_factory=set)
    tool_risks: dict[str, str] = field(default_factory=dict)
    required_env: set[str] = field(default_factory=set)
    env_allowlist: set[str] = field(default_factory=set)
    allow_unknown_tools: bool = False
    allow_write_tools: bool = False
    command_allowlist: set[str] = field(default_factory=set)
    argv_allowlist: list[list[str]] = field(default_factory=list)
    arg_deny_patterns: list[str] = field(default_factory=list)
    startup_timeout_s: float = 3.0
    call_timeout_s: float = 3.0
    idle_ttl_s: float = 5.0


@dataclass(frozen=True)
class RouterReceiptSettings:
    enabled: bool = False
    path: Path = Path("state/receipts/router-receipts.jsonl")
    memory_limit: int = 200
    max_disk_receipts: int = 5000
    max_file_bytes: int = 10 * 1024 * 1024
    file_mode: str = "600"


@dataclass(frozen=True)
class RouterSettings:
    adapter_allowlist: set[str] = field(default_factory=lambda: {"direct_stdio", "mcp_remote"})
    allowed_remote_hosts: set[str] = field(default_factory=lambda: {"gitmcp.io"})
    allowed_remote_paths: dict[str, set[str]] = field(
        default_factory=lambda: {"gitmcp.io": {"/docs"}}
    )
    allow_insecure_http: bool = False
    host: str = "127.0.0.1"
    port: int = 7791
    http_token: str | None = field(default=None, repr=False)
    receipts: RouterReceiptSettings = field(default_factory=RouterReceiptSettings)
    backends: dict[str, RouterBackendSettings] = field(default_factory=dict)


def resolve_router_config_path(path: Path | None = None) -> Path:
    if path is not None:
        return path
    override = os.environ.get("LAZY_MCP_ROUTER_CONFIG")
    if override:
        return Path(override)
    return DEFAULT_ROUTER_CONFIG


def load_router_config(path: Path | None = None) -> RouterSettings:
    config_path = resolve_router_config_path(path)
    if not config_path.exists():
        return RouterSettings()

    data = tomllib.loads(config_path.read_text(encoding="utf-8"))
    router = data.get("router") or {}
    if not isinstance(router, dict):
        return RouterSettings()

    backends: dict[str, RouterBackendSettings] = {}
    backend_rows = router.get("backends") or {}
    if isinstance(backend_rows, dict):
        for backend_id, row in backend_rows.items():
            if isinstance(row, dict):
                backends[str(backend_id)] = RouterBackendSettings(
                    enabled=row.get("enabled", False) is True,
                    runtime_enabled=row.get("runtime_enabled", False) is True,
                    runtime_fingerprint=str(row["runtime_fingerprint"])
                    if row.get("runtime_fingerprint")
                    else None,
                    allowed_tools=set(_string_list(row.get("allowed_tools"))),
                    tool_risks=_string_dict(row.get("tool_risks")),
                    required_env=set(_string_list(row.get("required_env"))),
                    env_allowlist=set(_string_list(row.get("env_allowlist"))),
                    allow_unknown_tools=row.get("allow_unknown_tools", False) is True,
                    allow_write_tools=row.get("allow_write_tools", False) is True,
                    command_allowlist=set(_string_list(row.get("command_allowlist"))),
                    argv_allowlist=_string_matrix(row.get("argv_allowlist")),
                    arg_deny_patterns=_string_list(row.get("arg_deny_patterns")),
                    startup_timeout_s=_float(row.get("startup_timeout_s"), 3.0),
                    call_timeout_s=_float(row.get("call_timeout_s"), 3.0),
                    idle_ttl_s=_float(row.get("idle_ttl_s"), 5.0),
                )

    receipt_row = router.get("receipts") if isinstance(router.get("receipts"), dict) else {}

    return RouterSettings(
        adapter_allowlist=set(
            _string_list(router.get("adapter_allowlist"), ["direct_stdio", "mcp_remote"])
        ),
        allowed_remote_hosts=set(_string_list(router.get("allowed_remote_hosts"), ["gitmcp.io"])),
        allowed_remote_paths=_string_set_dict(
            router.get("allowed_remote_paths"),
            {"gitmcp.io": {"/docs"}},
        ),
        allow_insecure_http=router.get("allow_insecure_http", False) is True,
        host=str(router.get("host", "127.0.0.1")),
        port=int(router.get("port", 7791)),
        http_token=str(router["http_token"]) if router.get("http_token") else None,
        receipts=RouterReceiptSettings(
            enabled=receipt_row.get("enabled", False) is True,
            path=Path(str(receipt_row.get("path") or "state/receipts/router-receipts.jsonl")),
            memory_limit=_int(receipt_row.get("memory_limit"), 200),
            max_disk_receipts=_int(receipt_row.get("max_disk_receipts"), 5000),
            max_file_bytes=_int(receipt_row.get("max_file_bytes"), 10 * 1024 * 1024),
            file_mode=str(receipt_row.get("file_mode") or "600"),
        ),
        backends=backends,
    )


def _string_list(value, default: list[str] | None = None) -> list[str]:
    if value is None:
        return list(default or [])
    if not isinstance(value, list):
        return []
    return [str(item) for item in value]


def _string_dict(value) -> dict[str, str]:
    if not isinstance(value, dict):
        return {}
    return {str(key): str(item) for key, item in value.items()}


def _string_matrix(value) -> list[list[str]]:
    if not isinstance(value, list):
        return []
    rows = []
    for item in value:
        if isinstance(item, list):
            rows.append([str(part) for part in item])
    return rows


def _string_set_dict(value, default: dict[str, set[str]] | None = None) -> dict[str, set[str]]:
    if value is None:
        return {
            str(key).lower(): {str(item) for item in items}
            for key, items in (default or {}).items()
        }
    if not isinstance(value, dict):
        return {}
    out: dict[str, set[str]] = {}
    for key, items in value.items():
        out[str(key).lower()] = set(_string_list(items))
    return out


def _float(value, default: float) -> float:
    if isinstance(value, bool):
        return default
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _int(value, default: int) -> int:
    if isinstance(value, bool):
        return default
    try:
        return int(value)
    except (TypeError, ValueError):
        return default
