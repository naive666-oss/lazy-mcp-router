from __future__ import annotations

import json
from pathlib import Path

from lazy_mcp_router.backend_compiler import MappingEnvResolver, runtime_fingerprint_for
from lazy_mcp_router.codex_config import scan_codex_configs
from lazy_mcp_router.default_cutover_policy import (
    CUTOVER_POLICY_SCHEMA_VERSION,
    build_cutover_policy_report,
)
from lazy_mcp_router.router_config import RouterBackendSettings, RouterSettings


def _write_codex_fixture(codex_dir: Path) -> None:
    codex_dir.mkdir()
    (codex_dir / "config.toml").write_text(
        """
[mcp_servers.git-mcp]
url = "https://gitmcp.io/docs"

[mcp_servers.agentmemory]
command = "npx"
args = ["-y", "@agentmemory/mcp@latest"]

[mcp_servers.agentmemory.env]
AGENTMEMORY_TOOLS = "core"
AGENTMEMORY_URL = "http://localhost:3111"

[mcp_servers.browseros]
url = "http://172.20.144.1:9200/mcp"
""",
        encoding="utf-8",
    )
    (codex_dir / "repo-ops.config.toml").write_text(
        """
[mcp_servers.git-mcp]
url = "https://gitmcp.io/docs"
""",
        encoding="utf-8",
    )


def _write_router_config(codex_dir: Path, config_path: Path) -> None:
    scan = scan_codex_configs(codex_dir)
    backend = next(item for item in scan.backends if item.backend_id == "repo-ops::git-mcp")
    settings = RouterSettings(
        adapter_allowlist={"direct_stdio", "mcp_remote"},
        allowed_remote_hosts={"gitmcp.io"},
        allowed_remote_paths={"gitmcp.io": {"/docs"}},
        backends={
            "repo-ops::git-mcp": RouterBackendSettings(
                enabled=True,
                runtime_enabled=True,
                allowed_tools={"fetch_generic_url_content"},
                tool_risks={"fetch_generic_url_content": "read"},
                startup_timeout_s=45.0,
                call_timeout_s=45.0,
                idle_ttl_s=60.0,
            )
        },
    )
    fingerprint = runtime_fingerprint_for(
        backend,
        settings,
        env_resolver=MappingEnvResolver({}),
        npx_available=True,
    )
    config_path.write_text(
        f"""
[router]
adapter_allowlist = ["direct_stdio", "mcp_remote"]
allowed_remote_hosts = ["gitmcp.io"]

[router.allowed_remote_paths]
"gitmcp.io" = ["/docs"]

[router.backends."repo-ops::git-mcp"]
enabled = true
runtime_enabled = true
runtime_fingerprint = "{fingerprint}"
allowed_tools = ["fetch_generic_url_content"]
tool_risks = {{ "fetch_generic_url_content" = "read" }}
required_env = []
env_allowlist = []
allow_unknown_tools = false
allow_write_tools = false
startup_timeout_s = 45
call_timeout_s = 45
idle_ttl_s = 60
""",
        encoding="utf-8",
    )


def test_default_cutover_policy_classifies_default_servers_without_secret_values(
    tmp_path: Path,
) -> None:
    codex_dir = tmp_path / ".codex"
    config_path = tmp_path / "router.config.toml"
    output_path = tmp_path / "state" / "step10.21-default-cutover-policy.json"
    _write_codex_fixture(codex_dir)
    _write_router_config(codex_dir, config_path)

    report = build_cutover_policy_report(
        codex_dir=codex_dir,
        config_path=config_path,
        output_path=output_path,
        npx_available=True,
        router_fetch_json=lambda path: {
            "items": [
                {
                    "backend_id": "repo-ops::git-mcp",
                    "profile": "repo-ops",
                    "server": "git-mcp",
                    "state": "HOT",
                    "trust_tier": "T5_RUNTIME_APPROVED",
                }
            ]
        },
        agentmemory_smoke_path=tmp_path / "missing-agentmemory-smoke.json",
        now=1234.0,
        write=True,
    )

    assert report["schema_version"] == CUTOVER_POLICY_SCHEMA_VERSION
    assert report["ok"] is True
    assert output_path.exists()
    assert report["summary"]["default_enabled_count"] == 3
    assert report["summary"]["move_to_router_count"] == 1
    assert report["summary"]["router_candidate_count"] == 1
    assert report["summary"]["blocked_count"] == 1
    assert report["recommended_default_servers"] == ["lazy-mcp-router", "agentmemory", "browseros"]

    assert report["move_to_router"][0]["server"] == "git-mcp"
    assert report["move_to_router"][0]["router_backend_id"] == "repo-ops::git-mcp"
    assert report["router_candidates"][0]["server"] == "agentmemory"
    assert report["router_candidates"][0]["required_env_keys"] == [
        "AGENTMEMORY_TOOLS",
        "AGENTMEMORY_URL",
    ]
    assert report["blocked"][0]["server"] == "browseros"
    assert report["blocked"][0]["blocking_reason"] == "private_http_remote_not_approved"

    rendered = output_path.read_text(encoding="utf-8")
    assert "core" not in rendered
    assert "SECRET" not in rendered
    assert "AGENTMEMORY_TOOLS" in rendered


def test_default_cutover_policy_promotes_agentmemory_after_read_only_smoke(tmp_path: Path) -> None:
    codex_dir = tmp_path / ".codex"
    config_path = tmp_path / "router.config.toml"
    smoke_path = tmp_path / "state" / "step10.22-agentmemory-smoke.json"
    _write_codex_fixture(codex_dir)
    _write_router_config(codex_dir, config_path)
    smoke_path.parent.mkdir()
    smoke_path.write_text(
        json.dumps(
            {
                "schema_version": "lazy_mcp_router_agentmemory_smoke.v1",
                "ok": True,
                "status": "fallback_core",
                "read_tool_count": 2,
                "read_tools": ["memory_recall", "memory_search"],
                "failure_reason": None,
            }
        ),
        encoding="utf-8",
    )

    report = build_cutover_policy_report(
        codex_dir=codex_dir,
        config_path=config_path,
        output_path=tmp_path / "report.json",
        npx_available=True,
        router_fetch_json=lambda path: {
            "items": [
                {
                    "backend_id": "repo-ops::git-mcp",
                    "profile": "repo-ops",
                    "server": "git-mcp",
                    "state": "HOT",
                    "trust_tier": "T5_RUNTIME_APPROVED",
                }
            ]
        },
        agentmemory_smoke_path=smoke_path,
        now=1234.0,
        write=False,
    )

    assert report["summary"]["move_to_router_count"] == 2
    assert report["summary"]["router_candidate_count"] == 0
    assert report["summary"]["keep_direct_count"] == 1
    assert report["recommended_default_servers"] == ["lazy-mcp-router", "browseros"]

    agentmemory = next(row for row in report["move_to_router"] if row["server"] == "agentmemory")
    assert agentmemory["router_backend_id"] == "default::agentmemory"
    assert agentmemory["trust_tier"] == "T5_RUNTIME_APPROVED"
    assert agentmemory["runtime_state"] == "fallback_core"
    assert agentmemory["reason"] == "agentmemory fallback_core smoke passed"


def test_default_cutover_policy_missing_default_is_not_ok(tmp_path: Path) -> None:
    codex_dir = tmp_path / ".codex"
    codex_dir.mkdir()
    config_path = tmp_path / "router.config.toml"
    config_path.write_text("[router]\n", encoding="utf-8")

    report = build_cutover_policy_report(
        codex_dir=codex_dir,
        config_path=config_path,
        output_path=tmp_path / "report.json",
        npx_available=True,
        router_fetch_json=lambda path: {"items": []},
        agentmemory_smoke_path=tmp_path / "missing-agentmemory-smoke.json",
        now=1234.0,
        write=False,
    )

    assert report["ok"] is False
    assert report["summary"]["default_enabled_count"] == 0
    assert report["recommended_default_servers"] == ["lazy-mcp-router"]
