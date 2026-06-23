from __future__ import annotations

import sys
from pathlib import Path

from lazy_mcp_router.agentmemory_smoke import (
    AGENTMEMORY_SMOKE_SCHEMA_VERSION,
    run_agentmemory_smoke,
)
from lazy_mcp_router.models import BackendConfig, BackendProtocol
from lazy_mcp_router.router import LazyMcpRouter

FIXTURE = Path(__file__).parent / "fixtures" / "fake_mcp_server.py"


def _write_codex_agentmemory(codex_dir: Path, *, scenario: str = "agentmemory_core") -> None:
    codex_dir.mkdir()
    (codex_dir / "config.toml").write_text(
        f"""
[mcp_servers.agentmemory]
command = "{sys.executable}"
args = ["{FIXTURE}", "--scenario", "{scenario}"]

[mcp_servers.agentmemory.env]
AGENTMEMORY_TOOLS = "core"
AGENTMEMORY_URL = "http://localhost:3111"
""",
        encoding="utf-8",
    )


def test_agentmemory_smoke_lists_tools_without_calling_write_tools(tmp_path: Path) -> None:
    codex_dir = tmp_path / ".codex"
    output_path = tmp_path / "state" / "step10.22-agentmemory-smoke.json"
    _write_codex_agentmemory(codex_dir)

    report = run_agentmemory_smoke(
        codex_dir=codex_dir,
        output_path=output_path,
        now=1234.0,
        write=True,
    )

    assert report["schema_version"] == AGENTMEMORY_SMOKE_SCHEMA_VERSION
    assert report["ok"] is True
    assert report["status"] == "fallback_core"
    assert report["backend_id"] == "default::agentmemory"
    assert report["tool_count"] == 3
    assert report["read_tools"] == ["memory_recall", "memory_search"]
    assert report["denied_tools"] == ["memory_save"]
    assert report["env_keys"] == ["AGENTMEMORY_TOOLS", "AGENTMEMORY_URL"]
    assert output_path.exists()

    rendered = output_path.read_text(encoding="utf-8")
    assert '"AGENTMEMORY_TOOLS": "core"' not in rendered
    assert "SECRET" not in rendered
    assert "AGENTMEMORY_TOOLS" in rendered


def test_agentmemory_smoke_blocks_when_startup_fails(tmp_path: Path) -> None:
    codex_dir = tmp_path / ".codex"
    _write_codex_agentmemory(codex_dir, scenario="crash_on_start")

    report = run_agentmemory_smoke(
        codex_dir=codex_dir,
        output_path=tmp_path / "report.json",
        now=1234.0,
        write=False,
    )

    assert report["ok"] is False
    assert report["status"] == "blocked"
    assert report["read_tools"] == []
    assert "SECRET" not in str(report)


def test_router_search_hides_loaded_agentmemory_tools_outside_allowlist() -> None:
    router = LazyMcpRouter(
        [
            BackendConfig(
                profile="default",
                server="agentmemory",
                protocol=BackendProtocol.MCP_STDIO,
                command=[sys.executable, str(FIXTURE), "--scenario", "agentmemory_core"],
                allowed_tools={"memory_recall", "memory_search"},
                allow_unknown_tools=False,
                allow_write_tools=False,
                declared_tools=[
                    {"name": "memory_recall", "description": "read", "risk": "read"},
                    {"name": "memory_search", "description": "read", "risk": "read"},
                ],
                startup_timeout_s=5,
                call_timeout_s=5,
                idle_ttl_s=5,
            )
        ]
    )
    try:
        assert router.load_server("default::agentmemory")["tool_count"] == 2
        names = [row["name"] for row in router.search_tools("memory", limit=20)]
        assert names == ["memory_recall", "memory_search"]
        assert "memory_save" not in names
        assert all(row["source"] == "loaded" for row in router.search_tools("memory", limit=20))
    finally:
        router.close()
