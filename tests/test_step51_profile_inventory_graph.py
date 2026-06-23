from __future__ import annotations

import json
from pathlib import Path

from lazy_mcp_router.mcp_profile_manager import (
    MCP_PROFILE_INVENTORY_SCHEMA_VERSION,
    build_mcp_profile_inventory_graph_report,
    main_inventory,
)


def _write_codex_profiles(codex_dir: Path) -> None:
    codex_dir.mkdir(parents=True)
    (codex_dir / "config.toml").write_text(
        """
[mcp_servers.browseros]
url = "http://127.0.0.1:3000/mcp"
enabled = false

[mcp_servers.lazy-mcp-router]
command = "/home/crazy/lazy-mcp-router/scripts/lazy-mcp-router-http"
args = ["--stdio"]
env = { ROUTER_TOKEN = "SECRET_VALUE_SHOULD_NOT_LEAK" }
""",
        encoding="utf-8",
    )
    (codex_dir / "browser.config.toml").write_text(
        """
[mcp_servers.git-mcp]
command = "npx"
args = ["-y", "git-mcp"]

[mcp_servers.chrome-devtools]
command = "npx"
args = ["-y", "chrome-devtools-mcp"]

[mcp_servers.playwright]
command = "npx"
args = ["-y", "@playwright/mcp"]
""",
        encoding="utf-8",
    )
    (codex_dir / "crypto-intel.config.toml").write_text(
        """
[mcp_servers.twitter]
command = "npx"
args = ["-y", "twitter-mcp"]
env = { TWITTER_TOKEN = "SECRET_VALUE_SHOULD_NOT_LEAK" }
""",
        encoding="utf-8",
    )


def test_inventory_graph_sanitizes_codex_profiles_without_secret_values(tmp_path: Path) -> None:
    codex_dir = tmp_path / ".codex"
    _write_codex_profiles(codex_dir)
    output = tmp_path / "state" / "step10.51.json"

    report = build_mcp_profile_inventory_graph_report(
        codex_dir=codex_dir,
        output_path=output,
        write=True,
        now=1234.0,
    )

    assert report["schema_version"] == MCP_PROFILE_INVENTORY_SCHEMA_VERSION
    assert report["status"] == "verified"
    assert report["failed_checks"] == []
    assert report["summary"]["profile_count"] == 3
    assert report["summary"]["default_servers"] == ["lazy-mcp-router"]
    assert report["server_index"]["browseros"]["enabled_count"] == 0
    assert report["server_index"]["browseros"]["disabled_count"] == 1
    assert report["server_index"]["lazy-mcp-router"]["env_keys"] == ["ROUTER_TOKEN"]
    text = output.read_text(encoding="utf-8")
    assert "SECRET_VALUE_SHOULD_NOT_LEAK" not in text
    assert "ROUTER_TOKEN" in text
    assert "TWITTER_TOKEN" in text


def test_inventory_graph_cli_dry_run_does_not_write_artifact(
    tmp_path: Path,
    capsys,
) -> None:
    codex_dir = tmp_path / ".codex"
    _write_codex_profiles(codex_dir)
    output = tmp_path / "state" / "dry-run.json"

    code = main_inventory(
        [
            "--codex-dir",
            str(codex_dir),
            "--output",
            str(output),
            "--dry-run",
            "--pretty",
        ]
    )

    captured = capsys.readouterr()
    assert code == 0
    assert '"schema_version": "step10.51.mcp_profile_inventory_graph.v1"' in captured.out
    assert not output.exists()


def test_inventory_graph_blocks_when_artifact_would_expose_secret_fragment(tmp_path: Path) -> None:
    codex_dir = tmp_path / ".codex"
    _write_codex_profiles(codex_dir)
    (codex_dir / "bad.config.toml").write_text(
        """
[mcp_servers."sk-should-block"]
command = "npx"
""",
        encoding="utf-8",
    )

    report = build_mcp_profile_inventory_graph_report(
        codex_dir=codex_dir,
        output_path=tmp_path / "state" / "unused.json",
        write=False,
    )

    assert report["status"] == "blocked"
    assert "artifact_secret_clean" in report["failed_checks"]
    assert "sk-should-block" in json.dumps(report)
