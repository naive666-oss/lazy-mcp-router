from __future__ import annotations

from lazy_mcp_router.capabilities import build_capabilities, is_npx_available
from lazy_mcp_router.codex_config import DiscoveredBackend
from lazy_mcp_router.router_config import RouterBackendSettings, RouterSettings


def discovered_backend(
    server: str,
    *,
    command: list[str] | None = None,
    url: str | None = None,
    enabled_in_codex: bool = True,
    env_keys: list[str] | None = None,
    auto_paths: list[str] | None = None,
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
        auto_paths=auto_paths or [],
    )


def test_t0_blocks_disabled_missing_connector_and_insecure_http() -> None:
    rows = build_capabilities(
        [
            discovered_backend(
                "disabled",
                command=["python", "-m", "server"],
                enabled_in_codex=False,
            ),
            discovered_backend("missing"),
            discovered_backend("plain_http", url="http://gitmcp.io/docs"),
        ],
        RouterSettings(),
        npx_available=True,
    )

    assert rows[0]["trust_tier"] == "T0_BLOCKED"
    assert rows[0]["activation_level"] == "discovered"
    assert rows[0]["diagnostics"] == ["disabled_in_codex"]

    assert rows[1]["trust_tier"] == "T0_BLOCKED"
    assert "missing_command_or_url" in rows[1]["diagnostics"]

    assert rows[2]["trust_tier"] == "T0_BLOCKED"
    assert rows[2]["url_host"] == "gitmcp.io"
    assert "insecure_http_blocked" in rows[2]["diagnostics"]


def test_t1_records_diagnostics_for_unknown_host_adapter_and_missing_npx() -> None:
    unknown_host = build_capabilities(
        [discovered_backend("remote", url="https://unknown.example/docs")],
        RouterSettings(allowed_remote_hosts={"gitmcp.io"}),
        npx_available=True,
    )[0]
    assert unknown_host["trust_tier"] == "T1_OBSERVED"
    assert unknown_host["activation_level"] == "discovered"
    assert "remote_host_not_allowlisted" in unknown_host["diagnostics"]

    missing_npx = build_capabilities(
        [discovered_backend("remote", url="https://gitmcp.io/docs")],
        RouterSettings(),
        npx_available=False,
    )[0]
    assert missing_npx["trust_tier"] == "T1_OBSERVED"
    assert "npx_missing" in missing_npx["diagnostics"]

    adapter_blocked = build_capabilities(
        [discovered_backend("local", command=["python", "-m", "server"])],
        RouterSettings(adapter_allowlist={"mcp_remote"}),
        npx_available=True,
    )[0]
    assert adapter_blocked["trust_tier"] == "T1_OBSERVED"
    assert "adapter_not_allowlisted:direct_stdio" in adapter_blocked["diagnostics"]


def test_command_backend_becomes_t2_eligible_without_raw_args() -> None:
    row = build_capabilities(
        [
            discovered_backend(
                "local",
                command=["/usr/local/bin/python3", "--token", "SECRET_ARG_VALUE"],
                env_keys=["API_TOKEN", "OTHER_KEY"],
                auto_paths=["/home/crazy/project"],
            )
        ],
        RouterSettings(),
        npx_available=True,
    )[0]

    assert row["trust_tier"] == "T2_LOCAL_CANDIDATE"
    assert row["activation_level"] == "eligible"
    assert row["adapter"] == "direct_stdio"
    assert row["command_name"] == "python3"
    assert row["args_count"] == 2
    assert row["env_keys"] == ["API_TOKEN", "OTHER_KEY"]
    assert row["env_contract"]["env_keys"] == ["API_TOKEN", "OTHER_KEY"]
    assert row["auto_path_count"] == 1
    assert row["source_provenance"]["auto_path_count"] == 1
    assert "router_backend_missing" in row["diagnostics"]
    assert row["activation_gate"]["eligible"] is True
    assert row["activation_gate"]["configured"] is False
    assert any(
        check["check"] == "direct_stdio_adapter_allowed" and check["result"] == "pass"
        for check in row["proof"]["eligibility"]
    )
    assert "SECRET_ARG_VALUE" not in str(row)
    assert "command" not in row
    assert "auto_paths" not in row


def test_https_allowed_remote_becomes_t3_eligible_without_raw_url() -> None:
    row = build_capabilities(
        [
            discovered_backend(
                "remote",
                url="https://gitmcp.io/docs",
            )
        ],
        RouterSettings(),
        npx_available=True,
    )[0]

    assert row["trust_tier"] == "T3_TRUSTED_REMOTE_CANDIDATE"
    assert row["activation_level"] == "eligible"
    assert row["adapter"] == "mcp_remote"
    assert row["url_scheme"] == "https"
    assert row["url_host"] == "gitmcp.io"
    assert row["transport_summary"]["adapter"] == "mcp_remote"
    assert row["transport_summary"]["url_host"] == "gitmcp.io"
    assert "router_backend_missing" in row["diagnostics"]
    assert "/docs" not in str(row)
    assert "url" not in row

    unsafe = build_capabilities(
        [
            discovered_backend(
                "remote",
                url="https://gitmcp.io/docs?token=SECRET_URL_VALUE",
            )
        ],
        RouterSettings(),
        npx_available=True,
    )[0]
    assert unsafe["trust_tier"] == "T1_OBSERVED"
    assert "remote_url_has_unsafe_parts" in unsafe["diagnostics"]
    assert "SECRET_URL_VALUE" not in str(unsafe)


def test_router_config_promotes_eligible_backend_to_t4_only_with_allowed_tools() -> None:
    settings = RouterSettings(
        backends={
            "default::local": RouterBackendSettings(enabled=True, allowed_tools={"echo"}),
            "default::no_tools": RouterBackendSettings(enabled=True, allowed_tools=set()),
        }
    )
    rows = build_capabilities(
        [
            discovered_backend("local", command=["python", "-m", "server"]),
            discovered_backend("no_tools", command=["python", "-m", "server"]),
        ],
        settings,
        npx_available=True,
    )

    assert rows[0]["trust_tier"] == "T4_CONFIGURED_BACKEND"
    assert rows[0]["activation_level"] == "configured"
    assert rows[0]["enabled_in_router_config"] is True
    assert rows[0]["allowed_tools_count"] == 1
    assert rows[0]["activation_gate"]["configured"] is True
    assert rows[0]["activation_gate"]["start_allowed"] is False
    assert rows[0]["activation_gate"]["call_allowed"] is False

    assert rows[1]["trust_tier"] == "T2_LOCAL_CANDIDATE"
    assert rows[1]["activation_level"] == "eligible"
    assert rows[1]["allowed_tools_count"] == 0
    assert "router_allowed_tools_missing" in rows[1]["diagnostics"]


def test_receipts_do_not_leak_raw_config_args_url_or_allowed_tools() -> None:
    row = build_capabilities(
        [
            discovered_backend(
                "remote",
                command=["npx", "-y", "SECRET_BRIDGE_ARG"],
                url="https://gitmcp.io/private/SECRET_PATH?key=SECRET_QUERY",
                env_keys=["SECRET_KEY_NAME"],
            )
        ],
        RouterSettings(
            backends={
                "default::remote": RouterBackendSettings(
                    enabled=True,
                    allowed_tools={"SECRET_ALLOWED_TOOL"},
                )
            }
        ),
        npx_available=True,
    )[0]

    text = str(row)
    assert row["trust_tier"] == "T1_OBSERVED"
    assert row["allowed_tools_count"] == 1
    assert row["command_name"] == "npx"
    assert row["args_count"] == 2
    assert row["url_host"] == "gitmcp.io"
    assert "remote_url_has_unsafe_parts" in row["diagnostics"]
    assert "SECRET_BRIDGE_ARG" not in text
    assert "SECRET_PATH" not in text
    assert "SECRET_QUERY" not in text
    assert "SECRET_ALLOWED_TOOL" not in text
    assert "allowed_tools" not in row


def test_required_env_gap_blocks_t4_promotion() -> None:
    row = build_capabilities(
        [discovered_backend("local", command=["python", "-m", "server"], env_keys=["API_TOKEN"])],
        RouterSettings(
            backends={
                "default::local": RouterBackendSettings(
                    enabled=True,
                    allowed_tools={"echo"},
                    required_env={"API_TOKEN", "MISSING_TOKEN"},
                    env_allowlist={"API_TOKEN"},
                )
            }
        ),
        npx_available=True,
    )[0]

    assert row["trust_tier"] == "T2_LOCAL_CANDIDATE"
    assert row["activation_level"] == "eligible"
    assert row["env_contract"]["required_env"] == ["API_TOKEN", "MISSING_TOKEN"]
    assert row["env_contract"]["missing_env_keys"] == ["MISSING_TOKEN"]
    assert row["env_contract"]["injectable_env_keys"] == ["API_TOKEN"]
    assert "required_env_missing" in row["diagnostics"]


def test_is_npx_available_uses_path_lookup(monkeypatch) -> None:
    monkeypatch.setattr("lazy_mcp_router.capabilities.shutil.which", lambda name: None)
    assert is_npx_available() is False

    monkeypatch.setattr("lazy_mcp_router.capabilities.shutil.which", lambda name: "/bin/npx")
    assert is_npx_available() is True
