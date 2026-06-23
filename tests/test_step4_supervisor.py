from __future__ import annotations

import sys
import time
from pathlib import Path

import pytest

from lazy_mcp_router.models import BackendConfig, BackendProtocol, BackendState
from lazy_mcp_router.protocol import ProtocolError, ProtocolTimeout
from lazy_mcp_router.router import LazyMcpRouter

FIXTURE = Path(__file__).parent / "fixtures" / "fake_mcp_server.py"


def backend(
    name: str,
    command: list[str],
    *,
    protocol: BackendProtocol = BackendProtocol.MCP_STDIO,
    startup_timeout_s: float = 0.25,
) -> BackendConfig:
    return BackendConfig(
        profile="test",
        server=name,
        protocol=protocol,
        command=command,
        allowed_tools={"echo"},
        declared_tools=[{"name": "echo", "description": "test tool", "risk": "read"}],
        startup_timeout_s=startup_timeout_s,
        call_timeout_s=0.25,
        idle_ttl_s=0.1,
    )


def fake_command(scenario: str) -> list[str]:
    return [sys.executable, str(FIXTURE), "--scenario", scenario]


def test_popen_failure_records_failed_runtime_and_redacted_audit() -> None:
    router = LazyMcpRouter([backend("missing_command", ["/no/such/lazy-mcp-command"])])
    try:
        with pytest.raises(FileNotFoundError):
            router.load_server("test::missing_command")
        runtime = router.registry.get_runtime("test::missing_command")
        assert runtime.state == BackendState.FAILED
        assert runtime.pid is None
        assert "startup failed" in str(runtime.failure_reason)
        startup = [event for event in router.receipts_recent() if event["kind"] == "startup"][-1]
        assert startup["status"] == "failed"
        assert "no/such" not in str(startup)
    finally:
        router.close()


def test_tools_list_parse_error_cleans_process_and_marks_failed() -> None:
    router = LazyMcpRouter([backend("invalid_tools", fake_command("invalid_tools_payload"))])
    try:
        with pytest.raises(ProtocolError):
            router.load_server("test::invalid_tools")
        runtime = router.registry.get_runtime("test::invalid_tools")
        assert runtime.state == BackendState.FAILED
        assert not router.supervisor.is_alive("test::invalid_tools")
        startup = [event for event in router.receipts_recent() if event["kind"] == "startup"][-1]
        assert startup["status"] == "failed"
    finally:
        router.close()


def test_startup_json_rpc_uses_total_deadline_for_unrelated_messages() -> None:
    router = LazyMcpRouter(
        [
            backend(
                "spam_startup",
                fake_command("spam_before_initialize"),
                startup_timeout_s=0.15,
            )
        ]
    )
    try:
        start = time.monotonic()
        with pytest.raises(ProtocolTimeout):
            router.load_server("test::spam_startup")
        elapsed = time.monotonic() - start
        assert elapsed < 0.5
        runtime = router.registry.get_runtime("test::spam_startup")
        assert runtime.state == BackendState.FAILED
        assert not router.supervisor.is_alive("test::spam_startup")
    finally:
        router.close()
