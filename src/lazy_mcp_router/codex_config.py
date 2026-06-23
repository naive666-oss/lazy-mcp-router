from __future__ import annotations

import hashlib
import json
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit


@dataclass(frozen=True)
class ScannerDiagnostic:
    severity: str
    code: str
    message: str
    source_file: str


@dataclass(frozen=True)
class DiscoveredBackend:
    profile: str
    server: str
    source_file: str
    source_type: str
    config_hash: str
    enabled_in_codex: bool
    command: list[str] = field(default_factory=list, repr=False)
    url: str | None = field(default=None, repr=False)
    env_keys: list[str] = field(default_factory=list)
    auto_paths: list[str] = field(default_factory=list)

    @property
    def backend_id(self) -> str:
        return f"{self.profile}::{self.server}"


@dataclass(frozen=True)
class CodexScanResult:
    backends: list[DiscoveredBackend]
    diagnostics: list[ScannerDiagnostic]
    auto_rules: list[dict[str, str]]


def scan_codex_configs(codex_dir: Path | None = None) -> CodexScanResult:
    root = codex_dir or (Path.home() / ".codex")
    diagnostics: list[ScannerDiagnostic] = []
    backends: list[DiscoveredBackend] = []
    auto_rules = _load_auto_rules(root / "mcp-auto.tsv", diagnostics)

    files: list[tuple[str, Path]] = [("default", root / "config.toml")]
    files.extend(
        (
            path.name[: -len(".config.toml")],
            path,
        )
        for path in sorted(root.glob("*.config.toml"))
    )

    for profile, path in files:
        if not path.exists():
            continue
        data = _load_toml(path, diagnostics)
        if data is None:
            continue
        servers = data.get("mcp_servers") or {}
        if not isinstance(servers, dict):
            diagnostics.append(
                ScannerDiagnostic(
                    severity="warn",
                    code="mcp_servers_not_object",
                    message="mcp_servers is not a TOML table",
                    source_file=path.name,
                )
            )
            continue
        for server, cfg in servers.items():
            if not isinstance(cfg, dict):
                diagnostics.append(
                    ScannerDiagnostic(
                        severity="warn",
                        code="server_config_not_object",
                        message=f"server config is not a TOML table: {server}",
                        source_file=path.name,
                    )
                )
                continue
            backends.append(_discover_backend(profile, str(server), cfg, path, auto_rules))

    return CodexScanResult(backends=backends, diagnostics=diagnostics, auto_rules=auto_rules)


def _load_toml(path: Path, diagnostics: list[ScannerDiagnostic]) -> dict[str, Any] | None:
    try:
        return tomllib.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        diagnostics.append(
            ScannerDiagnostic(
                severity="crit",
                code="toml_parse_error",
                message=f"failed to parse TOML: {exc}",
                source_file=path.name,
            )
        )
        return None


def _load_auto_rules(path: Path, diagnostics: list[ScannerDiagnostic]) -> list[dict[str, str]]:
    if not path.exists():
        return []
    rules: list[dict[str, str]] = []
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except Exception as exc:
        diagnostics.append(
            ScannerDiagnostic(
                severity="warn",
                code="mcp_auto_parse_error",
                message=f"failed to read mcp-auto.tsv: {exc}",
                source_file=path.name,
            )
        )
        return []
    for line in lines:
        text = line.strip()
        if not text or text.startswith("#"):
            continue
        cols = [col.strip() for col in text.split("\t") if col.strip()]
        if len(cols) < 2:
            diagnostics.append(
                ScannerDiagnostic(
                    severity="warn",
                    code="mcp_auto_malformed_row",
                    message="mcp-auto.tsv row must contain path and server",
                    source_file=path.name,
                )
            )
            continue
        rules.append({"path": cols[0], "server": cols[1]})
    return rules


def _discover_backend(
    profile: str,
    server: str,
    cfg: dict[str, Any],
    path: Path,
    auto_rules: list[dict[str, str]],
) -> DiscoveredBackend:
    command = _command_list(cfg)
    env = cfg.get("env")
    env_keys = sorted(str(key) for key in env) if isinstance(env, dict) else []
    return DiscoveredBackend(
        profile=profile,
        server=server,
        source_file=path.name,
        source_type="codex_profile",
        config_hash=_config_hash(cfg),
        enabled_in_codex=cfg.get("enabled", True) is not False,
        command=command,
        url=str(cfg["url"]) if cfg.get("url") else None,
        env_keys=env_keys,
        auto_paths=sorted(rule["path"] for rule in auto_rules if rule.get("server") == server),
    )


def _command_list(cfg: dict[str, Any]) -> list[str]:
    command = cfg.get("command")
    args = cfg.get("args")
    if not command:
        return []
    out = [str(command)]
    if isinstance(args, list):
        out.extend(str(arg) for arg in args)
    return out


def _config_hash(cfg: dict[str, Any]) -> str:
    env = cfg.get("env")
    args = cfg.get("args")
    url = urlsplit(str(cfg.get("url") or ""))
    payload = json.dumps(
        {
            "config_keys": sorted(str(key) for key in cfg),
            "enabled": cfg.get("enabled", True) is not False,
            "command_name": _command_name(str(cfg["command"])) if cfg.get("command") else None,
            "args_count": len(args) if isinstance(args, list) else 0,
            "url_scheme": url.scheme.lower() or None,
            "url_host": url.hostname.lower() if url.hostname else None,
            "env_keys": sorted(str(key) for key in env) if isinstance(env, dict) else [],
        },
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )
    return f"sha256:{hashlib.sha256(payload.encode('utf-8')).hexdigest()}"


def _command_name(command: str) -> str:
    return command.replace("\\", "/").rsplit("/", 1)[-1]
