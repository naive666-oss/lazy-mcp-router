from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

from lazy_mcp_router.codex_config import DiscoveredBackend, scan_codex_configs

LOCAL_DISCOVERY_SCHEMA_VERSION = "step11.local_discovery.v1"
DEFAULT_CODEX_DIR = Path("/home/crazy/.codex")
DEFAULT_ARTIFACT_PATH = Path("/home/crazy/lazy-mcp-router/state/step10.11-local-discovery.json")


def build_local_discovery_report(
    codex_dir: Path | None = None,
    *,
    artifact_path: Path | None = None,
) -> dict[str, Any]:
    scan = scan_codex_configs(codex_dir or DEFAULT_CODEX_DIR)
    items = [
        _discovery_item(backend)
        for backend in scan.backends
        if backend.command and backend.server != "lazy-mcp-router"
    ]
    report = {
        "schema_version": LOCAL_DISCOVERY_SCHEMA_VERSION,
        "ts": time.time(),
        "codex_dir": str(codex_dir or DEFAULT_CODEX_DIR),
        "item_count": len(items),
        "items": sorted(items, key=lambda item: item["backend_id"]),
        "diagnostics": [
            {
                "severity": diagnostic.severity,
                "code": diagnostic.code,
                "source_file": diagnostic.source_file,
            }
            for diagnostic in scan.diagnostics
        ],
    }
    if artifact_path is not None:
        artifact_path.parent.mkdir(parents=True, exist_ok=True)
        artifact_path.write_text(
            json.dumps(report, ensure_ascii=False, sort_keys=True, indent=2),
            encoding="utf-8",
        )
    return report


def main() -> int:
    report = build_local_discovery_report(artifact_path=DEFAULT_ARTIFACT_PATH)
    print(json.dumps(report, ensure_ascii=False, sort_keys=True, indent=2))
    return 0


def _discovery_item(backend: DiscoveredBackend) -> dict[str, Any]:
    recommendation = _recommendation(backend)
    return {
        "backend_id": backend.backend_id,
        "profile": backend.profile,
        "server": backend.server,
        "source_file": Path(backend.source_file).name,
        "command_name": _command_name(backend.command),
        "args_count": max(0, len(backend.command) - 1),
        "env_keys": sorted(backend.env_keys),
        "risk_bucket": _risk_bucket(backend),
        "recommendation": recommendation,
    }


def _recommendation(backend: DiscoveredBackend) -> str:
    if backend.env_keys:
        return "defer_secret"
    if _is_stateful_backend(backend):
        return "defer_stateful"
    return "candidate_read_only"


def _risk_bucket(backend: DiscoveredBackend) -> str:
    if backend.env_keys:
        return "secret_heavy"
    if _is_stateful_backend(backend):
        return "stateful"
    return "no_secret_local"


def _is_stateful_backend(backend: DiscoveredBackend) -> bool:
    text = " ".join([backend.server, *backend.command]).lower()
    return any(marker in text for marker in ("browser", "chrome", "playwright", "xactions"))


def _command_name(command: list[str]) -> str | None:
    if not command:
        return None
    return command[0].replace("\\", "/").rsplit("/", 1)[-1]


if __name__ == "__main__":
    raise SystemExit(main())
