from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path

import pytest

from lazy_mcp_router.configs import git_mcp_docs_backend
from lazy_mcp_router.models import BackendConfig, BackendProtocol, BackendState
from lazy_mcp_router.router import LazyMcpRouter

FIXTURE = Path(__file__).parent / "fixtures" / "fake_mcp_server.py"


def mcp_stdio_fake_backend() -> BackendConfig:
    return BackendConfig(
        profile="test",
        server="mcp_stdio_backend",
        protocol=BackendProtocol.MCP_STDIO,
        command=[sys.executable, str(FIXTURE), "--scenario", "normal"],
        allowed_tools={"echo"},
        declared_tools=[
            {
                "name": "echo",
                "description": "Declared MCP stdio echo tool without schema",
                "risk": "read",
            }
        ],
        startup_timeout_s=0.5,
        call_timeout_s=0.5,
        idle_ttl_s=0.2,
    )


def test_mcp_stdio_backend_search_describe_load_call_trace() -> None:
    router = LazyMcpRouter([mcp_stdio_fake_backend()])
    try:
        tool_id = router.search_tools("echo")[0]["tool_id"]
        assert router.registry.get_runtime("test::mcp_stdio_backend").state == BackendState.COLD

        detail = router.describe_tool(tool_id, load_if_missing=True)
        assert detail["loaded_from_backend"] is True
        assert detail["source"] == "loaded"
        assert detail["input_schema"]["properties"]["scenario"]["const"] == "normal"

        result = router.call_tool(detail["tool_id"], {"message": "jsonrpc-ok"})
        assert result["result"]["message"] == "jsonrpc-ok"
        assert router.registry.get_runtime("test::mcp_stdio_backend").state == BackendState.HOT
        assert [event for event in router.audit.recent() if event["kind"] == "startup"]
        assert [event for event in router.audit.recent() if event["kind"] == "call"]
    finally:
        router.close()


@pytest.mark.integration
def test_git_mcp_docs_real_smoke() -> None:
    if os.environ.get("RUN_GIT_MCP_SMOKE") != "1":
        pytest.skip("set RUN_GIT_MCP_SMOKE=1 to run the live GitMCP smoke test")
    if shutil.which("npx") is None:
        pytest.skip("npx is required for mcp-remote")

    router = LazyMcpRouter([git_mcp_docs_backend()])
    try:
        tool_id = router.search_tools("fetch generic")[0]["tool_id"]
        detail = router.describe_tool(tool_id, load_if_missing=True)
        assert detail["loaded_from_backend"] is True
        assert detail["source"] == "loaded"
        assert detail["input_schema"]

        result = router.call_tool(detail["tool_id"], {"url": "https://gitmcp.io/docs"})
        assert "GitMCP" in str(result)
        assert "SECRET_" not in str(router.status())
    finally:
        router.close()
