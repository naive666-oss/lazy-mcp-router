from __future__ import annotations

from pathlib import Path

from lazy_mcp_router.codex_config import scan_codex_configs
from lazy_mcp_router.router_config import load_router_config, resolve_router_config_path


def test_scan_codex_configs_discovers_profiles_and_hides_raw_values(tmp_path: Path) -> None:
    codex_dir = tmp_path / ".codex"
    codex_dir.mkdir()
    (codex_dir / "config.toml").write_text(
        """
[mcp_servers.git-mcp]
url = "https://gitmcp.io/docs?token=SECRET_URL_TOKEN"
env = { GITHUB_TOKEN = "SECRET_ENV_VALUE" }
""",
        encoding="utf-8",
    )
    (codex_dir / "repo-ops.config.toml").write_text(
        """
[mcp_servers.local-tools]
command = "python"
args = ["server.py", "--token", "SECRET_ARG_VALUE"]
enabled = false
env = { API_TOKEN = "SECRET_API_VALUE" }
""",
        encoding="utf-8",
    )
    (codex_dir / "mcp-auto.tsv").write_text(
        """
# path	server
/home/crazy/lazy-mcp-router	git-mcp
malformed
""",
        encoding="utf-8",
    )

    result = scan_codex_configs(codex_dir)

    by_id = {backend.backend_id: backend for backend in result.backends}
    assert set(by_id) == {"default::git-mcp", "repo-ops::local-tools"}
    assert by_id["default::git-mcp"].env_keys == ["GITHUB_TOKEN"]
    assert by_id["default::git-mcp"].auto_paths == ["/home/crazy/lazy-mcp-router"]
    assert by_id["repo-ops::local-tools"].enabled_in_codex is False
    assert by_id["repo-ops::local-tools"].command[0] == "python"

    rendered = str(result)
    assert "SECRET_ENV_VALUE" not in rendered
    assert "SECRET_API_VALUE" not in rendered
    assert "SECRET_ARG_VALUE" not in rendered
    assert "SECRET_URL_TOKEN" not in rendered
    assert any(item.code == "mcp_auto_malformed_row" for item in result.diagnostics)


def test_scan_codex_configs_reports_malformed_toml(tmp_path: Path) -> None:
    codex_dir = tmp_path / ".codex"
    codex_dir.mkdir()
    (codex_dir / "broken.config.toml").write_text(
        "[mcp_servers.bad\n",
        encoding="utf-8",
    )

    result = scan_codex_configs(codex_dir)

    assert result.backends == []
    assert any(item.code == "toml_parse_error" for item in result.diagnostics)


def test_router_config_loads_repo_overlay_and_hides_token(
    tmp_path: Path,
    monkeypatch,
) -> None:
    config_path = tmp_path / "router.config.toml"
    config_path.write_text(
        """
[router]
adapter_allowlist = ["direct_stdio", "mcp_remote"]
allowed_remote_hosts = ["gitmcp.io", "example.com"]
allow_insecure_http = false
host = "127.0.0.1"
port = 7792
http_token = "SECRET_HTTP_TOKEN"

[router.backends."default::git-mcp"]
enabled = true
allowed_tools = ["fetch_generic_url_content"]
required_env = ["GITHUB_TOKEN"]
env_allowlist = ["GITHUB_TOKEN"]
allow_unknown_tools = false
allow_write_tools = false
""",
        encoding="utf-8",
    )
    monkeypatch.setenv("LAZY_MCP_ROUTER_CONFIG", str(config_path))

    settings = load_router_config()

    assert resolve_router_config_path() == config_path
    assert settings.port == 7792
    assert "example.com" in settings.allowed_remote_hosts
    assert settings.backends["default::git-mcp"].enabled is True
    assert settings.backends["default::git-mcp"].allowed_tools == {"fetch_generic_url_content"}
    assert settings.backends["default::git-mcp"].required_env == {"GITHUB_TOKEN"}
    assert "SECRET_HTTP_TOKEN" not in str(settings)
