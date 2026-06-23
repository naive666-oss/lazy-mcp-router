from __future__ import annotations

import sys
from pathlib import Path

from lazy_mcp_router.models import BackendConfig, BackendState
from lazy_mcp_router.router import LazyMcpRouter

FIXTURE = Path(__file__).parent / "fixtures" / "fake_mcp_server.py"


def backend_with_tools(
    server: str,
    scenario: str,
    declared_tools: list[dict],
    *,
    profile: str = "test",
    env_allowlist: set[str] | None = None,
) -> BackendConfig:
    return BackendConfig(
        profile=profile,
        server=server,
        command=[sys.executable, str(FIXTURE), "--scenario", scenario],
        allowed_tools={str(tool["name"]) for tool in declared_tools},
        declared_tools=declared_tools,
        env={"API_TOKEN": "SECRET_PHASE2_TOKEN"},
        env_allowlist=env_allowlist or set(),
        startup_timeout_s=0.5,
        call_timeout_s=0.5,
        idle_ttl_s=0.2,
    )


def test_search_summary_has_metadata_and_does_not_start_backend() -> None:
    router = LazyMcpRouter(
        [
            backend_with_tools(
                "repo",
                "normal",
                [
                    {
                        "name": "search",
                        "description": "Search git repositories",
                        "inputSchema": {"type": "object"},
                        "risk": "read",
                        "requiresAuth": False,
                    }
                ],
            )
        ]
    )
    try:
        results = router.search_tools("search")
        assert len(results) == 1
        row = results[0]
        assert "input_schema" not in row
        assert row["display"] == "repo.search"
        assert row["profile"] == "test"
        assert row["server"] == "repo"
        assert row["risk"] == "read"
        assert row["requires_auth"] is False
        assert row["source"] == "declared"
        assert isinstance(row["last_seen"], float)
        assert row["score"] > 0

        runtime = router.registry.get_runtime("test::repo")
        assert runtime.state == BackendState.COLD
        assert [event for event in router.audit.recent() if event["kind"] == "startup"] == []
    finally:
        router.close()


def test_describe_tool_returns_full_schema_without_starting_when_declared_schema_exists() -> None:
    router = LazyMcpRouter(
        [
            backend_with_tools(
                "repo",
                "normal",
                [
                    {
                        "name": "search",
                        "description": "Search git repositories",
                        "inputSchema": {
                            "type": "object",
                            "properties": {"query": {"type": "string"}},
                        },
                    }
                ],
            )
        ]
    )
    try:
        tool_id = router.search_tools("search")[0]["tool_id"]
        detail = router.describe_tool(tool_id, load_if_missing=False)
        assert detail["input_schema"]["properties"]["query"]["type"] == "string"
        assert detail["loaded_from_backend"] is False
        assert router.registry.get_runtime("test::repo").state == BackendState.COLD
    finally:
        router.close()


def test_describe_tool_loads_backend_when_declared_schema_is_missing() -> None:
    router = LazyMcpRouter(
        [
            backend_with_tools(
                "repo",
                "normal",
                [{"name": "echo", "description": "Declared without schema"}],
            )
        ]
    )
    try:
        tool_id = router.search_tools("echo")[0]["tool_id"]
        cold_detail = router.describe_tool(tool_id, load_if_missing=False)
        assert cold_detail["input_schema"] == {}
        assert cold_detail["loaded_from_backend"] is False
        assert router.registry.get_runtime("test::repo").state == BackendState.COLD

        loaded_detail = router.describe_tool(tool_id, load_if_missing=True)
        assert loaded_detail["input_schema"]["properties"]["scenario"]["const"] == "normal"
        assert loaded_detail["loaded_from_backend"] is True
        assert loaded_detail["source"] == "loaded"
        assert router.registry.get_runtime("test::repo").state == BackendState.HOT
    finally:
        router.close()


def test_search_ranking_exact_name_beats_description_and_backend_match() -> None:
    router = LazyMcpRouter(
        [
            backend_with_tools(
                "alpha",
                "normal",
                [
                    {
                        "name": "search",
                        "description": "Generic repository lookup",
                        "inputSchema": {"type": "object"},
                    }
                ],
            ),
            backend_with_tools(
                "beta",
                "normal",
                [
                    {
                        "name": "lookup",
                        "description": "Can search repositories",
                        "inputSchema": {"type": "object"},
                    }
                ],
            ),
            backend_with_tools(
                "search_backend",
                "normal",
                [
                    {
                        "name": "inspect",
                        "description": "Backend name match only",
                        "inputSchema": {"type": "object"},
                    }
                ],
            ),
        ]
    )
    try:
        results = router.search_tools("search", limit=3)
        assert [row["display"] for row in results] == [
            "alpha.search",
            "beta.lookup",
            "search_backend.inspect",
        ]
        assert results[0]["score"] > results[1]["score"] > results[2]["score"]
    finally:
        router.close()


def test_search_limit_is_capped_at_25() -> None:
    router = LazyMcpRouter(
        [
            backend_with_tools(
                f"server_{index}",
                "normal",
                [
                    {
                        "name": f"tool_{index}",
                        "description": "Common match",
                        "inputSchema": {"type": "object"},
                    }
                ],
            )
            for index in range(30)
        ]
    )
    try:
        assert len(router.search_tools("common", limit=30)) == 25
        assert len(router.search_tools("common", limit=5)) == 5
    finally:
        router.close()


def test_requires_auth_defaults_from_env_allowlist() -> None:
    router = LazyMcpRouter(
        [
            backend_with_tools(
                "auth_backend",
                "normal",
                [
                    {
                        "name": "read_secure",
                        "description": "Needs auth",
                        "inputSchema": {"type": "object"},
                        "risk": "read",
                    }
                ],
                env_allowlist={"API_TOKEN"},
            )
        ]
    )
    try:
        row = router.search_tools("secure")[0]
        assert row["requires_auth"] is True
        assert row["risk"] == "read"
    finally:
        router.close()
