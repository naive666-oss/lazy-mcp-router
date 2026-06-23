from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from lazy_mcp_router.audit import AuditLog
from lazy_mcp_router.models import BackendConfig, BackendState
from lazy_mcp_router.redaction import redact
from lazy_mcp_router.router import LazyMcpRouter

FIXTURE = Path(__file__).parent / "fixtures" / "fake_mcp_server.py"


def backend(
    *,
    name: str = "secure_backend",
    risk: str = "read",
    required_env: set[str] | None = None,
    env: dict[str, str] | None = None,
    env_allowlist: set[str] | None = None,
    allow_unknown_tools: bool = False,
    allow_write_tools: bool = False,
) -> BackendConfig:
    return BackendConfig(
        profile="test",
        server=name,
        command=[sys.executable, str(FIXTURE), "--scenario", "normal"],
        allowed_tools={"echo"},
        allow_unknown_tools=allow_unknown_tools,
        allow_write_tools=allow_write_tools,
        env=env or {},
        env_allowlist=env_allowlist or set(),
        required_env=required_env or set(),
        declared_tools=[
            {
                "name": "echo",
                "description": "Safety contract test tool",
                "risk": risk,
                "inputSchema": {"type": "object"},
            }
        ],
        startup_timeout_s=0.5,
        call_timeout_s=0.5,
        idle_ttl_s=0.2,
    )


def echo_tool(router: LazyMcpRouter) -> str:
    return router.search_tools("echo")[0]["tool_id"]


def test_read_only_default_policy_gates_risk_levels() -> None:
    read_router = LazyMcpRouter([backend(risk="read")])
    try:
        result = read_router.call_tool(echo_tool(read_router), {"message": "ok"})
        assert result["result"]["message"] == "ok"
    finally:
        read_router.close()

    unknown_router = LazyMcpRouter([backend(name="unknown_backend", risk="unknown")])
    try:
        with pytest.raises(PermissionError):
            unknown_router.call_tool(echo_tool(unknown_router), {"message": "blocked"})
        policy_receipt = unknown_router.receipts_recent()[-1]
        assert policy_receipt["policy_decision"] == "DENY"
        assert "unknown-risk" in policy_receipt["policy_reason"]
    finally:
        unknown_router.close()

    write_router = LazyMcpRouter([backend(name="write_backend", risk="write")])
    try:
        with pytest.raises(PermissionError):
            write_router.call_tool(echo_tool(write_router), {"message": "blocked"})
        assert write_router.receipts_recent()[-1]["policy_decision"] == "DENY"
    finally:
        write_router.close()


def test_explicit_unknown_and_write_flags_allow_calls() -> None:
    unknown_router = LazyMcpRouter(
        [backend(name="unknown_allowed", risk="unknown", allow_unknown_tools=True)]
    )
    try:
        assert unknown_router.call_tool(echo_tool(unknown_router), {"message": "ok"})
    finally:
        unknown_router.close()

    write_router = LazyMcpRouter(
        [backend(name="write_allowed", risk="write", allow_write_tools=True)]
    )
    try:
        assert write_router.call_tool(echo_tool(write_router), {"message": "ok"})
    finally:
        write_router.close()


def test_missing_required_env_blocks_start_and_status_does_not_leak_env_value() -> None:
    router = LazyMcpRouter(
        [
            backend(
                required_env={"API_TOKEN"},
                env={"OTHER_TOKEN": "SECRET_OTHER_VALUE"},
                env_allowlist={"OTHER_TOKEN"},
            )
        ]
    )
    try:
        with pytest.raises(PermissionError):
            router.load_server("test::secure_backend")
        runtime = router.registry.get_runtime("test::secure_backend")
        assert runtime.state == BackendState.BLOCKED

        backend_row = router.backends()[0]
        assert backend_row["missing_env_keys"] == ["API_TOKEN"]
        assert backend_row["env_keys"] == ["OTHER_TOKEN"]
        assert "SECRET_OTHER_VALUE" not in str(router.status())
        assert "SECRET_OTHER_VALUE" not in str(router.backends())
        assert "API_TOKEN" in str(router.backends())
    finally:
        router.close()


def test_required_env_is_not_automatically_injected() -> None:
    config = backend(
        required_env={"API_TOKEN"},
        env={"API_TOKEN": "SECRET_ALLOWED_ONLY_IF_ALLOWLISTED"},
        env_allowlist=set(),
    )
    router = LazyMcpRouter([config])
    try:
        router.load_server("test::secure_backend")
        startup_receipt = [
            event for event in router.receipts_recent() if event["kind"] == "startup"
        ][-1]
        assert "API_TOKEN" not in str(startup_receipt)
        assert "SECRET_ALLOWED_ONLY_IF_ALLOWLISTED" not in str(router.receipts_recent())
    finally:
        router.close()


def test_receipts_are_zero_content_and_have_hashes() -> None:
    router = LazyMcpRouter([backend(risk="read")])
    try:
        tool_id = echo_tool(router)
        router.call_tool(
            tool_id,
            {
                "message": "normal text",
                "Authorization": "Bearer sk-live-abcdef123456",
            },
        )
        call_receipt = [event for event in router.receipts_recent() if event["kind"] == "call"][-1]
        assert call_receipt["receipt_id"].startswith("evt_")
        assert call_receipt["session_id"].startswith("router_")
        assert call_receipt["input_hash"].startswith("sha256:")
        assert call_receipt["output_hash"].startswith("sha256:")
        assert call_receipt["schema_hash"]
        assert call_receipt["detail"] == {}
        assert call_receipt["redaction_status"] == "hit"
        assert "sensitive_key" in call_receipt["redaction_rules"]
        assert "Authorization" in str(call_receipt["redacted_fields"])
        assert "normal text" not in str(call_receipt)
        assert "sk-live" not in str(call_receipt)
    finally:
        router.close()


def test_receipt_store_memory_limit_and_opt_in_jsonl(tmp_path: Path) -> None:
    path = tmp_path / "receipts.jsonl"
    audit = AuditLog(path, memory_limit=2, max_disk_receipts=2)
    router = LazyMcpRouter([backend(risk="read")], audit=audit)
    try:
        tool_id = echo_tool(router)
        router.call_tool(tool_id, {"message": "one"})
        router.call_tool(tool_id, {"message": "two"})
        router.call_tool(tool_id, {"message": "three"})

        stats = audit.stats()
        assert stats["receipt_log_enabled"] is True
        assert stats["receipt_log_full"] is True
        assert stats["receipt_disk_count"] == 2
        assert len(audit.recent(10)) == 2

        lines = path.read_text(encoding="utf-8").splitlines()
        assert len(lines) == 2
        for line in lines:
            payload = json.loads(line)
            assert payload["detail"] == {}
            assert "one" not in line
            assert "two" not in line
    finally:
        router.close()


def test_safe_observability_methods_are_zero_content() -> None:
    router = LazyMcpRouter([backend(risk="read")])
    try:
        router.call_tool(echo_tool(router), {"message": "SECRET_VISIBLE_IF_RAW"})

        assert set(router.healthz()) == {"ok", "session_id", "ts"}
        status = router.status()
        assert "backends" not in status
        assert "tools" not in status
        assert "traces" not in status
        assert status["receipt_count"] >= 1
        assert router.tools()[0]["risk"] == "read"
        assert "SECRET_VISIBLE_IF_RAW" not in str(router.status())
        assert "SECRET_VISIBLE_IF_RAW" not in str(router.backends())
        assert "SECRET_VISIBLE_IF_RAW" not in str(router.tools())
        assert "SECRET_VISIBLE_IF_RAW" not in str(router.receipts_recent())

        receipt_id = router.receipts_recent()[-1]["receipt_id"]
        assert router.receipt(receipt_id) is not None
        assert router.receipt("missing") is None
    finally:
        router.close()


def test_redaction_rules_cover_known_patterns_and_url_query() -> None:
    payload = {
        "url": "https://api.example.com/data?token=abc123&market=btc",
        "Authorization": "Bearer sk-live-abcdef123456",
        "cookie": "session=ghp_abcdef123456",
        "query": "github repo search",
        "schema_hash": "abcdef1234567890",
    }
    redacted = redact(payload)
    assert redacted["url"] == "https://api.example.com/data?token=%3Credacted%3E&market=btc"
    assert redacted["Authorization"] == "<redacted>"
    assert redacted["cookie"] == "<redacted>"
    assert redacted["query"] == "github repo search"
    assert redacted["schema_hash"] == "abcdef1234567890"
