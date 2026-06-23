from __future__ import annotations

import json
from pathlib import Path

from lazy_mcp_router.local_discovery import build_local_discovery_report


def test_local_discovery_classifies_candidates_without_leaking_values(tmp_path: Path) -> None:
    codex_dir = tmp_path / ".codex"
    codex_dir.mkdir()
    (codex_dir / "code-intel.config.toml").write_text(
        """
[mcp_servers.git-mcp]
url = "https://gitmcp.io/docs"

[mcp_servers.serena]
command = "/home/crazy/.local/bin/uvx"
args = ["--from", "git+https://github.com/oraios/serena", "serena", "start-mcp-server"]
""",
        encoding="utf-8",
    )
    (codex_dir / "repo-ops.config.toml").write_text(
        """
[mcp_servers.github]
command = "/home/crazy/.codex/mcp-cache/server-github/node_modules/.bin/mcp-server-github"
args = ["x", "@modelcontextprotocol/server-github"]
env = { GITHUB_PERSONAL_ACCESS_TOKEN = "SECRET_PAT_VALUE" }
""",
        encoding="utf-8",
    )
    (codex_dir / "browser.config.toml").write_text(
        """
[mcp_servers.chrome-devtools]
command = "npx"
args = ["-y", "chrome-devtools-mcp@latest"]
""",
        encoding="utf-8",
    )

    report = build_local_discovery_report(codex_dir)
    rendered = json.dumps(report, sort_keys=True)
    by_id = {item["backend_id"]: item for item in report["items"]}

    assert report["schema_version"] == "step11.local_discovery.v1"
    assert by_id["code-intel::serena"]["recommendation"] == "candidate_read_only"
    assert by_id["browser::chrome-devtools"]["recommendation"] == "defer_stateful"
    assert by_id["repo-ops::github"]["recommendation"] == "defer_secret"
    assert by_id["repo-ops::github"]["env_keys"] == ["GITHUB_PERSONAL_ACCESS_TOKEN"]
    assert by_id["repo-ops::github"]["args_count"] == 2
    assert "SECRET_PAT_VALUE" not in rendered
    assert "@modelcontextprotocol/server-github" not in rendered


def test_local_discovery_can_write_artifact(tmp_path: Path) -> None:
    codex_dir = tmp_path / ".codex"
    artifact = tmp_path / "discovery.json"
    codex_dir.mkdir()
    (codex_dir / "coingecko-ui.config.toml").write_text(
        """
[mcp_servers.coingecko-ui-ops]
command = "npm"
args = ["--prefix", "/home/crazy/MY_MCP/coingecko-ui-ops", "run", "mcp"]
""",
        encoding="utf-8",
    )

    report = build_local_discovery_report(codex_dir, artifact_path=artifact)
    artifact_payload = json.loads(artifact.read_text(encoding="utf-8"))

    assert report["items"][0]["backend_id"] == "coingecko-ui::coingecko-ui-ops"
    assert artifact_payload == report
