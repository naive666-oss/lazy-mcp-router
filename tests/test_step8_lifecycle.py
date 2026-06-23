from __future__ import annotations

import sys
import time
from pathlib import Path

import pytest

from lazy_mcp_router.models import BackendConfig, BackendProtocol, BackendState
from lazy_mcp_router.protocol import ProtocolTimeout
from lazy_mcp_router.router import LazyMcpRouter

FIXTURE = Path(__file__).parent / "fixtures" / "fake_mcp_server.py"


def backend(
    name: str,
    scenario: str,
    *,
    failure_cooldown_s: float = 0.5,
    startup_timeout_s: float = 0.25,
    call_timeout_s: float = 0.25,
) -> BackendConfig:
    return BackendConfig(
        profile="test",
        server=name,
        protocol=BackendProtocol.MCP_STDIO,
        command=[sys.executable, str(FIXTURE), "--scenario", scenario],
        allowed_tools={"echo"},
        declared_tools=[{"name": "echo", "description": "lifecycle tool", "risk": "read"}],
        startup_timeout_s=startup_timeout_s,
        call_timeout_s=call_timeout_s,
        failure_cooldown_s=failure_cooldown_s,
        idle_ttl_s=0.2,
    )


def echo_tool(router: LazyMcpRouter, backend_id: str) -> str:
    for row in router.search_tools("echo", 20):
        if row["backend_id"] == backend_id:
            return row["tool_id"]
    raise AssertionError(f"missing echo tool for {backend_id}")


def test_failed_backend_enters_cooldown_and_refuses_immediate_restart() -> None:
    router = LazyMcpRouter([backend("slow", "slow_start")])
    try:
        with pytest.raises(ProtocolTimeout):
            router.load_server("test::slow")
        runtime = router.registry.get_runtime("test::slow")
        assert runtime.state == BackendState.FAILED
        assert runtime.cooldown_until is not None
        assert runtime.failure_count == 1

        with pytest.raises(PermissionError):
            router.load_server("test::slow")
        assert [event for event in router.receipts_recent() if event["kind"] == "cooldown"]
    finally:
        router.close()


def test_cooldown_expires_and_allows_restart_attempt() -> None:
    router = LazyMcpRouter([backend("slow", "slow_start", failure_cooldown_s=0.01)])
    try:
        with pytest.raises(ProtocolTimeout):
            router.load_server("test::slow")
        time.sleep(0.03)
        with pytest.raises(ProtocolTimeout):
            router.load_server("test::slow")
        assert router.registry.get_runtime("test::slow").failure_count == 2
    finally:
        router.close()


def test_call_timeout_clears_stale_pid_and_records_transition() -> None:
    router = LazyMcpRouter([backend("hang", "hang_on_call")])
    try:
        tool_id = echo_tool(router, "test::hang")
        with pytest.raises(ProtocolTimeout):
            router.call_tool(tool_id, {"message": "hang"})
        runtime = router.registry.get_runtime("test::hang")
        assert runtime.state == BackendState.FAILED
        assert runtime.pid is None
        assert any(event["kind"] == "state_transition" for event in router.receipts_recent())
    finally:
        router.close()


def test_health_probe_reconciles_dead_hot_process() -> None:
    router = LazyMcpRouter([backend("normal", "normal")])
    try:
        tool_id = echo_tool(router, "test::normal")
        router.call_tool(tool_id, {"message": "ok"})
        runtime = router.registry.get_runtime("test::normal")
        pid = runtime.pid
        assert pid is not None

        process = router.supervisor._processes["test::normal"]
        process.terminate()
        process.wait(timeout=1)
        runtime.state = BackendState.HOT
        runtime.pid = pid
        rows = router.backends()

        assert rows[0]["state"] == BackendState.FAILED.value
        assert rows[0]["pid"] is None
        assert any(
            event["kind"] == "health" and event["status"] == "failed"
            for event in router.receipts_recent()
        )
    finally:
        router.close()
