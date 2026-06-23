from __future__ import annotations

import subprocess
import sys
from dataclasses import replace
from pathlib import Path

import pytest

from lazy_mcp_router.backend_compiler import MappingEnvResolver, runtime_fingerprint_for
from lazy_mcp_router.codex_config import CodexScanResult, DiscoveredBackend
from lazy_mcp_router.models import BackendProtocol, BackendState
from lazy_mcp_router.router_config import RouterBackendSettings, RouterSettings
from lazy_mcp_router.router_factory import build_router_from_scan

FIXTURE = Path(__file__).parent / "fixtures" / "fake_mcp_server.py"


def discovered_backend(
    server: str,
    *,
    command: list[str] | None = None,
    url: str | None = None,
    env_keys: list[str] | None = None,
    enabled_in_codex: bool = True,
) -> DiscoveredBackend:
    return DiscoveredBackend(
        profile="default",
        server=server,
        source_file="/home/crazy/.codex/config.toml",
        source_type="codex_profile",
        config_hash=f"sha256:{server}",
        enabled_in_codex=enabled_in_codex,
        command=command or [],
        url=url,
        env_keys=env_keys or [],
    )


def scan(*backends: DiscoveredBackend) -> CodexScanResult:
    return CodexScanResult(backends=list(backends), diagnostics=[], auto_rules=[])


def fake_command(scenario: str = "normal") -> list[str]:
    return [sys.executable, str(FIXTURE), "--scenario", scenario]


def t5_settings(
    backend: DiscoveredBackend,
    router_backend: RouterBackendSettings,
    *,
    env_resolver: MappingEnvResolver | None = None,
) -> RouterSettings:
    settings = RouterSettings(backends={backend.backend_id: router_backend})
    fingerprint = runtime_fingerprint_for(
        backend,
        settings,
        env_resolver=env_resolver or MappingEnvResolver({}),
        npx_available=True,
    )
    return replace(
        settings,
        backends={
            backend.backend_id: replace(
                router_backend,
                runtime_enabled=True,
                runtime_fingerprint=fingerprint,
            )
        },
    )


def local_runtime_backend(
    *,
    allowed_tools: set[str] | None = None,
    tool_risks: dict[str, str] | None = None,
    required_env: set[str] | None = None,
    env_allowlist: set[str] | None = None,
    allow_unknown_tools: bool = False,
    allow_write_tools: bool = False,
) -> RouterBackendSettings:
    command = fake_command()
    return RouterBackendSettings(
        enabled=True,
        allowed_tools=allowed_tools or {"echo"},
        required_env=required_env or set(),
        env_allowlist=env_allowlist or set(),
        tool_risks=tool_risks or {},
        command_allowlist={sys.executable},
        argv_allowlist=[command],
        allow_unknown_tools=allow_unknown_tools,
        allow_write_tools=allow_write_tools,
    )


def test_only_t5_runtime_approved_backends_enter_registry_and_capabilities_keep_inventory() -> None:
    t4 = discovered_backend("configured_only", command=fake_command())
    t5 = discovered_backend("runtime_approved", command=fake_command())
    t3 = discovered_backend("remote_candidate", url="https://gitmcp.io/docs")
    settings = t5_settings(t5, local_runtime_backend(tool_risks={"echo": "read"}))
    settings = replace(
        settings,
        backends={
            **settings.backends,
            t4.backend_id: local_runtime_backend(tool_risks={"echo": "read"}),
        },
    )

    router = build_router_from_scan(
        scan(t4, t5, t3),
        settings,
        env_resolver=MappingEnvResolver({}),
        npx_available=True,
    )
    try:
        assert set(router.registry.backends) == {t5.backend_id}
        assert router.search_tools("echo")[0]["backend_id"] == t5.backend_id

        by_id = {row["backend_id"]: row for row in router.capabilities()}
        assert by_id[t4.backend_id]["trust_tier"] == "T4_CONFIGURED_BACKEND"
        assert by_id[t4.backend_id]["activation_gate"]["start_allowed"] is False
        assert by_id[t5.backend_id]["trust_tier"] == "T5_RUNTIME_APPROVED"
        assert by_id[t5.backend_id]["activation_gate"]["start_allowed"] is True
        assert by_id[t3.backend_id]["trust_tier"] == "T3_TRUSTED_REMOTE_CANDIDATE"
    finally:
        router.close()


def test_runtime_fingerprint_mismatch_keeps_backend_configured_but_not_runnable() -> None:
    backend = discovered_backend("mismatch", command=fake_command())
    settings = RouterSettings(
        backends={
            backend.backend_id: replace(
                local_runtime_backend(tool_risks={"echo": "read"}),
                runtime_enabled=True,
                runtime_fingerprint="sha256:not-the-current-runtime-fingerprint",
            )
        }
    )

    router = build_router_from_scan(
        scan(backend),
        settings,
        env_resolver=MappingEnvResolver({}),
        npx_available=True,
    )
    try:
        assert router.registry.backends == {}
        row = router.capabilities()[0]
        assert row["trust_tier"] == "T4_CONFIGURED_BACKEND"
        assert "runtime_fingerprint_mismatch" in row["diagnostics"]
        assert row["runtime_contract"]["expected_runtime_fingerprint"].startswith("sha256:")
    finally:
        router.close()


def test_required_env_must_be_resolved_and_allowlisted_for_runtime_approval() -> None:
    backend = discovered_backend(
        "needs_env",
        command=fake_command(),
        env_keys=["API_TOKEN"],
    )
    missing_injectable = RouterSettings(
        backends={
            backend.backend_id: replace(
                local_runtime_backend(required_env={"API_TOKEN"}, tool_risks={"echo": "read"}),
                runtime_enabled=True,
                runtime_fingerprint="sha256:any",
            )
        }
    )

    blocked = build_router_from_scan(
        scan(backend),
        missing_injectable,
        env_resolver=MappingEnvResolver({"API_TOKEN": "SECRET_ENV_VALUE"}),
        npx_available=True,
    )
    try:
        row = blocked.capabilities()[0]
        assert row["trust_tier"] == "T2_LOCAL_CANDIDATE"
        assert "required_env_not_injectable" in row["diagnostics"]
        assert blocked.registry.backends == {}
    finally:
        blocked.close()

    env_resolver = MappingEnvResolver({"API_TOKEN": "SECRET_ENV_VALUE"})
    allowed_backend = local_runtime_backend(
        required_env={"API_TOKEN"},
        env_allowlist={"API_TOKEN"},
        tool_risks={"echo": "read"},
    )
    allowed = build_router_from_scan(
        scan(backend),
        t5_settings(backend, allowed_backend, env_resolver=env_resolver),
        env_resolver=env_resolver,
        npx_available=True,
    )
    try:
        assert set(allowed.registry.backends) == {backend.backend_id}
        config = allowed.registry.get_backend(backend.backend_id)
        assert config.env == {"API_TOKEN": "SECRET_ENV_VALUE"}
        assert "SECRET_ENV_VALUE" not in str(allowed.capabilities())
        assert "SECRET_ENV_VALUE" not in str(allowed.backends())
    finally:
        allowed.close()


def test_remote_runtime_gates_reject_secret_url_parts_and_unlisted_paths() -> None:
    clean = discovered_backend("gitmcp", url="https://gitmcp.io/docs")
    settings = t5_settings(
        clean,
        RouterBackendSettings(
            enabled=True,
            allowed_tools={"fetch_generic_url_content"},
            tool_risks={"fetch_generic_url_content": "read"},
        ),
    )

    router = build_router_from_scan(
        scan(clean),
        settings,
        env_resolver=MappingEnvResolver({}),
        npx_available=True,
    )
    try:
        config = router.registry.get_backend(clean.backend_id)
        assert config.protocol == BackendProtocol.MCP_STDIO
        assert config.command == ["npx", "-y", "mcp-remote", "https://gitmcp.io/docs"]
    finally:
        router.close()

    bad_rows = [
        discovered_backend("userinfo", url="https://token@gitmcp.io/docs"),
        discovered_backend("query", url="https://gitmcp.io/docs?token=SECRET_URL_VALUE"),
        discovered_backend("fragment", url="https://gitmcp.io/docs#secret"),
        discovered_backend("unlisted_path", url="https://gitmcp.io/private"),
    ]
    bad_router = build_router_from_scan(
        scan(*bad_rows),
        settings,
        env_resolver=MappingEnvResolver({}),
        npx_available=True,
    )
    try:
        assert bad_router.registry.backends == {}
        rendered = str(bad_router.capabilities())
        assert "SECRET_URL_VALUE" not in rendered
        assert "/private" not in rendered
        assert all(row["trust_tier"] != "T5_RUNTIME_APPROVED" for row in bad_router.capabilities())
    finally:
        bad_router.close()


def test_factory_does_not_spawn_process_on_construction_search_or_capabilities(monkeypatch) -> None:
    backend = discovered_backend("cold", command=fake_command())
    settings = t5_settings(backend, local_runtime_backend(tool_risks={"echo": "read"}))

    def fail_popen(*_args, **_kwargs):
        raise AssertionError("factory/search/capabilities must not spawn")

    monkeypatch.setattr(subprocess, "Popen", fail_popen)
    router = build_router_from_scan(
        scan(backend),
        settings,
        env_resolver=MappingEnvResolver({}),
        npx_available=True,
    )
    try:
        assert router.search_tools("echo")
        assert router.capabilities()[0]["runtime_overlay"]["state"] == BackendState.COLD.value
        assert [event for event in router.receipts_recent() if event["kind"] == "startup"] == []
    finally:
        router.close()


def test_tool_risks_read_allows_call_unknown_default_denies_and_overlay_updates() -> None:
    read_backend = discovered_backend("readable", command=fake_command())
    read_router = build_router_from_scan(
        scan(read_backend),
        t5_settings(read_backend, local_runtime_backend(tool_risks={"echo": "read"})),
        env_resolver=MappingEnvResolver({}),
        npx_available=True,
    )
    try:
        tool_id = read_router.search_tools("echo")[0]["tool_id"]
        result = read_router.call_tool(tool_id, {"message": "ok"})
        assert result["result"]["message"] == "ok"
        row = read_router.capabilities()[0]
        assert row["runtime_overlay"]["state"] == BackendState.HOT.value
        assert row["runtime_overlay"]["call_count"] == 1
    finally:
        read_router.close()

    unknown_backend = discovered_backend("unknown", command=fake_command())
    unknown_router = build_router_from_scan(
        scan(unknown_backend),
        t5_settings(unknown_backend, local_runtime_backend()),
        env_resolver=MappingEnvResolver({}),
        npx_available=True,
    )
    try:
        tool_id = unknown_router.search_tools("echo")[0]["tool_id"]
        with pytest.raises(PermissionError):
            unknown_router.call_tool(tool_id, {"message": "blocked"})
    finally:
        unknown_router.close()
