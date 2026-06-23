from __future__ import annotations

import os
import sys
import threading
from pathlib import Path

import pytest

from lazy_mcp_router.models import BackendConfig, BackendState
from lazy_mcp_router.protocol import ProtocolError, ProtocolTimeout
from lazy_mcp_router.router import LazyMcpRouter

FIXTURE = Path(__file__).parent / "fixtures" / "fake_mcp_server.py"


def fake_backend(
    name: str,
    scenario: str,
    *,
    startup_timeout_s: float = 0.5,
    call_timeout_s: float = 0.5,
    idle_ttl_s: float = 0.2,
) -> BackendConfig:
    return BackendConfig(
        profile="test",
        server=name,
        command=[sys.executable, str(FIXTURE), "--scenario", scenario],
        allowed_tools={"echo"},
        declared_tools=[
            {
                "name": "echo",
                "description": f"Declared echo tool for {scenario}",
                "risk": "read",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "message": {"type": "string"},
                        "scenario": {"const": scenario},
                    },
                    "additionalProperties": True,
                },
            }
        ],
        env={"SECRET_TOKEN": "SECRET_ENV_VALUE"},
        env_allowlist=set(),
        startup_timeout_s=startup_timeout_s,
        call_timeout_s=call_timeout_s,
        idle_ttl_s=idle_ttl_s,
    )


def get_echo_tool(router: LazyMcpRouter, backend_id: str) -> str:
    matches = [item["tool_id"] for item in router.search_tools("echo", limit=20)]
    for tool_id in matches:
        if tool_id.startswith(f"{backend_id}::echo@"):
            return tool_id
    raise AssertionError(f"missing echo tool for {backend_id}")


def test_normal_backend_search_describe_load_call_trace() -> None:
    router = LazyMcpRouter([fake_backend("normal_backend", "normal")])
    try:
        tool_id = get_echo_tool(router, "test::normal_backend")
        description = router.describe_tool(tool_id)
        assert description["input_schema"]["properties"]["scenario"]["const"] == "normal"

        result = router.call_tool(tool_id, {"message": "hello"})
        assert result["result"]["message"] == "hello"

        runtime = router.registry.get_runtime("test::normal_backend")
        assert runtime.state == BackendState.HOT
        assert runtime.call_count == 1
        assert router.audit.recent()[-1]["kind"] == "call"
    finally:
        router.close()


def test_slow_start_backend_times_out_and_does_not_hang() -> None:
    router = LazyMcpRouter([fake_backend("slow_start_backend", "slow_start")])
    try:
        with pytest.raises(ProtocolTimeout):
            router.load_server("test::slow_start_backend")
        runtime = router.registry.get_runtime("test::slow_start_backend")
        assert runtime.state == BackendState.FAILED
        assert "startup failed" in str(runtime.failure_reason)
    finally:
        router.close()


def test_crash_on_start_backend_records_failed_state() -> None:
    router = LazyMcpRouter([fake_backend("crash_on_start_backend", "crash_on_start")])
    try:
        with pytest.raises((ProtocolError, ProtocolTimeout)):
            router.load_server("test::crash_on_start_backend")
        runtime = router.registry.get_runtime("test::crash_on_start_backend")
        assert runtime.state == BackendState.FAILED
        assert "startup failed" in str(runtime.failure_reason)
    finally:
        router.close()


def test_hang_on_call_backend_times_out_and_cleans_process() -> None:
    router = LazyMcpRouter(
        [
            fake_backend("hang_on_call_backend", "hang_on_call"),
            fake_backend("normal_backend", "normal"),
        ]
    )
    try:
        hang_tool = get_echo_tool(router, "test::hang_on_call_backend")
        with pytest.raises(ProtocolTimeout):
            router.call_tool(hang_tool, {"message": "hang"})

        hang_runtime = router.registry.get_runtime("test::hang_on_call_backend")
        assert hang_runtime.state == BackendState.FAILED
        assert not router.supervisor.is_alive("test::hang_on_call_backend")

        normal_tool = get_echo_tool(router, "test::normal_backend")
        result = router.call_tool(normal_tool, {"message": "recovered"})
        assert result["result"]["message"] == "recovered"
    finally:
        router.close()


def test_duplicate_tool_names_keep_unique_canonical_ids() -> None:
    router = LazyMcpRouter(
        [
            fake_backend("normal_backend", "normal"),
            fake_backend("duplicate_tool_backend", "duplicate_tool"),
        ]
    )
    try:
        results = router.search_tools("echo", limit=20)
        echo_ids = [item["tool_id"] for item in results if item["name"] == "echo"]
        assert len(echo_ids) == 2
        assert len(set(echo_ids)) == 2
        assert any(tool_id.startswith("test::normal_backend::echo@") for tool_id in echo_ids)
        assert any(
            tool_id.startswith("test::duplicate_tool_backend::echo@") for tool_id in echo_ids
        )
    finally:
        router.close()


def test_secret_leak_backend_redacts_result_trace_and_status() -> None:
    router = LazyMcpRouter([fake_backend("secret_leak_backend", "secret_leak")])
    try:
        tool_id = get_echo_tool(router, "test::secret_leak_backend")
        result = router.call_tool(tool_id, {"message": "x"})
        assert "SECRET_" not in str(result)
        assert "SECRET_" not in str(router.audit.recent())
        assert "SECRET_" not in str(router.status())
    finally:
        router.close()


def test_concurrent_cold_calls_singleflight_one_process() -> None:
    router = LazyMcpRouter([fake_backend("normal_backend", "normal", startup_timeout_s=2.0)])
    try:
        tool_id = get_echo_tool(router, "test::normal_backend")
        results: list[dict] = []

        def call() -> None:
            results.append(router.call_tool(tool_id, {"message": "ok"}))

        threads = [threading.Thread(target=call), threading.Thread(target=call)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        assert len(results) == 2
        startups = [event for event in router.audit.recent() if event["kind"] == "startup"]
        assert len(startups) == 1
        runtime = router.registry.get_runtime("test::normal_backend")
        assert runtime.call_count == 2
    finally:
        router.close()


def test_idle_cleanup_removes_router_owned_process() -> None:
    router = LazyMcpRouter([fake_backend("normal_backend", "normal", idle_ttl_s=0.0)])
    try:
        tool_id = get_echo_tool(router, "test::normal_backend")
        router.call_tool(tool_id, {"message": "ok"})
        pid = router.registry.get_runtime("test::normal_backend").pid
        assert pid is not None

        router.cleanup_idle()
        assert not router.supervisor.is_alive("test::normal_backend")
        with pytest.raises(ProcessLookupError):
            os.kill(pid, 0)
    finally:
        router.close()
