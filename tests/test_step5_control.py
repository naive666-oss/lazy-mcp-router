from __future__ import annotations

import sys
from pathlib import Path

from lazy_mcp_router.control import ControlPlane
from lazy_mcp_router.models import BackendConfig, BackendProtocol, BackendState
from lazy_mcp_router.router import LazyMcpRouter

FIXTURE = Path(__file__).parent / "fixtures" / "fake_mcp_server.py"


def backend(
    *,
    name: str = "repo",
    risk: str = "read",
    allow_unknown_tools: bool = False,
) -> BackendConfig:
    return BackendConfig(
        profile="test",
        server=name,
        protocol=BackendProtocol.MCP_STDIO,
        command=[sys.executable, str(FIXTURE), "--scenario", "normal"],
        allowed_tools={"echo"},
        allow_unknown_tools=allow_unknown_tools,
        declared_tools=[
            {
                "name": "echo",
                "description": "Step 5 control tool",
                "risk": risk,
            }
        ],
        startup_timeout_s=0.5,
        call_timeout_s=0.5,
        idle_ttl_s=0.2,
    )


def test_control_core_search_load_and_call_use_safe_envelope() -> None:
    router = LazyMcpRouter([backend()])
    control = ControlPlane(router)
    try:
        search = control.execute("search_tools", {"query": "echo"}).to_dict()
        assert search["schema_version"] == "step5.v1"
        assert search["ok"] is True
        assert search["command"] == "search_tools"
        assert search["receipt_id"] is None
        tool_id = search["result"]["items"][0]["tool_id"]
        assert router.registry.get_runtime("test::repo").state == BackendState.COLD

        load = control.execute("load_server", {"backend_id": "test::repo"}).to_dict()
        assert load["ok"] is True
        assert load["result"]["state"] == BackendState.HOT.value
        assert load["receipt_id"].startswith("evt_")

        call = control.execute(
            "call_tool",
            {"tool_id": tool_id, "arguments": {"message": "SECRET_VISIBLE_IF_RAW"}},
        ).to_dict()
        assert call["ok"] is True
        assert call["receipt_id"].startswith("evt_")
        assert "SECRET_VISIBLE_IF_RAW" not in str(call)
    finally:
        router.close()


def test_control_core_returns_safe_errors_for_unknown_command_and_policy_denial() -> None:
    router = LazyMcpRouter([backend(name="unknown_risk", risk="unknown")])
    control = ControlPlane(router)
    try:
        unknown = control.execute("missing_command", {}).to_dict()
        assert unknown["ok"] is False
        assert unknown["error"]["code"] == "unknown_command"
        assert unknown["result"] is None

        tool_id = control.execute("search_tools", {"query": "echo"}).to_dict()["result"]["items"][
            0
        ]["tool_id"]
        denied = control.execute(
            "call_tool",
            {"tool_id": tool_id, "arguments": {"message": "blocked"}},
        ).to_dict()
        assert denied["ok"] is False
        assert denied["error"]["code"] == "permission_denied"
        assert "unknown-risk" in denied["error"]["message"]
        assert "blocked" not in str(denied)
    finally:
        router.close()
