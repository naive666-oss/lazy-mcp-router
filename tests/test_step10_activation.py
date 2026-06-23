from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from lazy_mcp_router.activation import (
    DEFAULT_ACTIVATION_MANIFEST,
    activation_report,
    build_router_from_activation_manifest,
    compile_activation,
    load_activation_manifest,
)
from lazy_mcp_router.cli import run_cli
from lazy_mcp_router.http_cli import main as http_main

FIXTURE = Path(__file__).parent / "fixtures" / "fake_mcp_server.py"


def write_manifest(path: Path, *, token: str = "SECRET_MANIFEST_VALUE") -> None:
    path.write_text(
        f"""
[activation]
name = "test-activation"

[[backends]]
profile = "synthetic"
server = "canary"
kind = "synthetic"
command = "{sys.executable}"
args = ["{FIXTURE}", "--scenario", "normal"]
allowed_tools = ["echo"]
tool_risks = {{ echo = "read" }}
env = {{ API_TOKEN = "{token}" }}
env_keys = ["API_TOKEN"]
required_env = ["API_TOKEN"]
env_allowlist = ["API_TOKEN"]
""",
        encoding="utf-8",
    )


def test_missing_activation_manifest_loads_safe_default(tmp_path: Path) -> None:
    manifest = load_activation_manifest(tmp_path / "router.activation.toml")

    assert manifest.source_path == DEFAULT_ACTIVATION_MANIFEST
    assert manifest.name == "default"
    assert manifest.backends == []

    envelope = compile_activation(tmp_path / "router.activation.toml").to_dict()
    assert envelope["schema_version"] == "step10.activation.v1"
    assert envelope["ok"] is False
    assert envelope["manifest_summary"]["backend_count"] == 0
    assert "manifest_missing" in envelope["blocked_reasons"]


def test_activation_dry_run_redacts_secret_values_and_reports_t5_readiness(
    tmp_path: Path, monkeypatch
) -> None:
    manifest_path = tmp_path / "router.activation.toml"
    write_manifest(manifest_path)
    monkeypatch.setenv("API_TOKEN", "PROCESS_ENV_SECRET_VALUE")

    envelope = compile_activation(manifest_path).to_dict()
    rendered = json.dumps(envelope, sort_keys=True)

    assert envelope["ok"] is True
    assert envelope["manifest_summary"] == {
        "source_path": str(manifest_path),
        "name": "test-activation",
        "backend_count": 1,
        "synthetic_backend_count": 1,
    }
    assert envelope["capability_readiness"]["t5_runtime_approved_count"] == 1
    assert envelope["t5_readiness"]["ready"] is True
    assert envelope["secret_redaction_proof"]["secret_value_leaked"] is False
    assert "SECRET_MANIFEST_VALUE" not in rendered
    assert "PROCESS_ENV_SECRET_VALUE" not in rendered
    assert "API_TOKEN" in rendered


def test_activation_write_router_config_outputs_repo_local_t5_config_without_secret(
    tmp_path: Path, monkeypatch
) -> None:
    manifest_path = tmp_path / "router.activation.toml"
    output_path = tmp_path / "router.config.toml"
    write_manifest(manifest_path)
    monkeypatch.setenv("API_TOKEN", "PROCESS_ENV_SECRET_VALUE")

    envelope = compile_activation(
        manifest_path,
        write_router_config=True,
        router_config_path=output_path,
    ).to_dict()
    config_text = output_path.read_text(encoding="utf-8")

    assert envelope["router_config_plan"]["write_performed"] is True
    assert '[router.backends."synthetic::canary"]' in config_text
    assert 'runtime_fingerprint = "sha256:' in config_text
    assert "API_TOKEN" in config_text
    assert "SECRET_MANIFEST_VALUE" not in config_text
    assert "PROCESS_ENV_SECRET_VALUE" not in config_text


def test_cli_activate_dry_run_and_write_router_config(tmp_path: Path, monkeypatch) -> None:
    manifest_path = tmp_path / "router.activation.toml"
    output_path = tmp_path / "router.config.toml"
    write_manifest(manifest_path)
    monkeypatch.setenv("API_TOKEN", "PROCESS_ENV_SECRET_VALUE")

    code, dry_run = run_cli(["activate", "--dry-run", "--manifest", str(manifest_path)])
    assert code == 0
    assert dry_run["schema_version"] == "step10.activation.v1"
    assert dry_run["ok"] is True

    code, written = run_cli(
        [
            "activate",
            "--dry-run",
            "--manifest",
            str(manifest_path),
            "--write-router-config",
            "--config",
            str(output_path),
        ]
    )
    assert code == 0
    assert written["router_config_plan"]["output_path"] == str(output_path)
    assert output_path.exists()


def test_http_cli_constructs_router_and_calls_existing_server(monkeypatch, tmp_path: Path) -> None:
    calls: dict[str, Any] = {}

    def fake_build_router_from_codex(**kwargs: Any):
        calls["factory"] = kwargs
        return "router"

    def fake_run_http_server(router: Any, *, host: str, port: int, token: str | None) -> None:
        calls["server"] = {"router": router, "host": host, "port": port, "token": token}

    monkeypatch.setattr(
        "lazy_mcp_router.http_cli.build_router_from_codex",
        fake_build_router_from_codex,
    )
    monkeypatch.setattr("lazy_mcp_router.http_cli.run_http_server", fake_run_http_server)

    assert (
        http_main(
            [
                "--config",
                str(tmp_path / "router.config.toml"),
                "--host",
                "127.0.0.1",
                "--port",
                "7788",
                "--token",
                "SECRET_HTTP_TOKEN",
                "--no-npx-check",
            ]
        )
        == 0
    )
    assert calls["factory"]["config_path"] == tmp_path / "router.config.toml"
    assert calls["factory"]["npx_available"] is True
    assert calls["server"] == {
        "router": "router",
        "host": "127.0.0.1",
        "port": 7788,
        "token": "SECRET_HTTP_TOKEN",
    }


def test_http_cli_can_build_router_from_activation_manifest(monkeypatch, tmp_path: Path) -> None:
    calls: dict[str, Any] = {}
    manifest_path = tmp_path / "router.activation.toml"
    write_manifest(manifest_path)

    def fake_build_router_from_activation_manifest(path: Path, **kwargs: Any):
        calls["factory"] = {"path": path, **kwargs}
        return "router"

    def fake_run_http_server(router: Any, *, host: str, port: int, token: str | None) -> None:
        calls["server"] = {"router": router, "host": host, "port": port, "token": token}

    monkeypatch.setattr(
        "lazy_mcp_router.http_cli.build_router_from_activation_manifest",
        fake_build_router_from_activation_manifest,
    )
    monkeypatch.setattr("lazy_mcp_router.http_cli.run_http_server", fake_run_http_server)

    assert (
        http_main(
            [
                "--manifest",
                str(manifest_path),
                "--host",
                "127.0.0.1",
                "--port",
                "7791",
                "--no-npx-check",
            ]
        )
        == 0
    )
    assert calls["factory"] == {"path": manifest_path, "npx_available": True}
    assert calls["server"] == {
        "router": "router",
        "host": "127.0.0.1",
        "port": 7791,
        "token": None,
    }


def test_activation_manifest_builder_returns_runtime_router(tmp_path: Path) -> None:
    manifest_path = tmp_path / "router.activation.toml"
    manifest_path.write_text(
        f"""
[[backends]]
profile = "synthetic"
server = "canary"
kind = "synthetic"
command = "{sys.executable}"
args = ["{FIXTURE}", "--scenario", "normal"]
allowed_tools = ["echo"]
tool_risks = {{ echo = "read" }}
""",
        encoding="utf-8",
    )

    router = build_router_from_activation_manifest(manifest_path)
    try:
        results = router.search_tools("echo")
        assert results[0]["backend_id"] == "synthetic::canary"
    finally:
        router.close()


def test_synthetic_activation_report_runs_search_load_and_call_without_external_tokens(
    tmp_path: Path, monkeypatch
) -> None:
    manifest_path = tmp_path / "router.activation.toml"
    write_manifest(manifest_path)
    monkeypatch.setenv("API_TOKEN", "PROCESS_ENV_SECRET_VALUE")

    report = activation_report(manifest_path)

    assert report["schema_version"] == "step10.activation_report.v1"
    assert report["ok"] is True
    assert report["status"] == "ready"
    assert report["synthetic_canary"]["status"] == "ready"
    assert report["real_canary"]["status"] == "warn"
    assert "not configured" in report["real_canary"]["reason"]
    assert [step["command"] for step in report["steps"]] == [
        "search_tools",
        "load_tool",
        "call_tool",
    ]


def test_activation_compile_approves_real_gitmcp_backend(tmp_path: Path) -> None:
    manifest_path = tmp_path / "router.activation.toml"
    manifest_path.write_text(
        f"""
[activation]
name = "dual-canary"

[[backends]]
profile = "synthetic"
server = "canary"
kind = "synthetic"
command = "{sys.executable}"
args = ["{FIXTURE}", "--scenario", "normal"]
allowed_tools = ["echo"]
tool_risks = {{ echo = "read" }}

[[backends]]
profile = "repo-ops"
server = "git-mcp"
kind = "remote"
url = "https://gitmcp.io/docs"
allowed_tools = ["fetch_generic_url_content"]
tool_risks = {{ fetch_generic_url_content = "read" }}

[real_canary]
profile = "repo-ops"
server = "git-mcp"
tool_query = "fetch generic"
arguments = {{ url = "https://gitmcp.io/docs" }}
""",
        encoding="utf-8",
    )

    envelope = compile_activation(manifest_path).to_dict()
    rendered = json.dumps(envelope, sort_keys=True)

    assert envelope["ok"] is True
    assert envelope["router_config_plan"]["t5_backend_count"] == 2
    assert "repo-ops::git-mcp" in envelope["t5_readiness"]["runtime_approved_backend_ids"]
    assert "SECRET_" not in rendered

    router = build_router_from_activation_manifest(manifest_path)
    gitmcp = router.registry.get_backend("repo-ops::git-mcp")
    try:
        assert gitmcp.startup_timeout_s == 45.0
        assert gitmcp.call_timeout_s == 45.0
        assert gitmcp.idle_ttl_s == 60.0
    finally:
        router.close()


def test_activation_report_marks_real_canary_ready_for_local_read_backend(tmp_path: Path) -> None:
    manifest_path = tmp_path / "router.activation.toml"
    manifest_path.write_text(
        f"""
[activation]
name = "dual-local-canary"

[[backends]]
profile = "synthetic"
server = "canary"
kind = "synthetic"
command = "{sys.executable}"
args = ["{FIXTURE}", "--scenario", "normal"]
allowed_tools = ["echo"]
tool_risks = {{ echo = "read" }}

[[backends]]
profile = "repo-ops"
server = "git-mcp"
kind = "local"
command = "{sys.executable}"
args = ["{FIXTURE}", "--scenario", "normal"]
allowed_tools = ["echo"]
tool_risks = {{ echo = "read" }}

[real_canary]
profile = "repo-ops"
server = "git-mcp"
tool_query = "echo"
arguments = {{ message = "real canary" }}
""",
        encoding="utf-8",
    )

    report = activation_report(manifest_path)
    rendered = json.dumps(report, sort_keys=True)

    assert report["ready_for_step11"] is True
    assert report["real_canary"]["status"] == "ready"
    assert report["real_canary"]["backend_id"] == "repo-ops::git-mcp"
    assert [step["command"] for step in report["real_steps"]] == [
        "search_tools",
        "load_tool",
        "call_tool",
    ]
    assert "SECRET_" not in rendered
    assert all(step["ok"] for step in report["steps"])
    assert "SECRET_MANIFEST_VALUE" not in rendered
    assert "PROCESS_ENV_SECRET_VALUE" not in rendered


def test_activation_report_runs_configured_real_canary(tmp_path: Path) -> None:
    manifest_path = tmp_path / "router.activation.toml"
    manifest_path.write_text(
        f"""
[activation]
name = "real-canary-ready"

[[backends]]
profile = "synthetic"
server = "canary"
kind = "synthetic"
command = "{sys.executable}"
args = ["{FIXTURE}", "--scenario", "normal"]
allowed_tools = ["echo"]
tool_risks = {{ echo = "read" }}

[[backends]]
profile = "repo-ops"
server = "github"
kind = "synthetic"
command = "{sys.executable}"
args = ["{FIXTURE}", "--scenario", "normal"]
allowed_tools = ["echo"]
tool_risks = {{ echo = "read" }}

[real_canary]
profile = "repo-ops"
server = "github"
tool_query = "echo"
arguments = {{ message = "real canary" }}
""",
        encoding="utf-8",
    )

    report = activation_report(manifest_path)

    assert report["ready_for_step11"] is True
    assert report["real_canary"]["status"] == "ready"
    assert report["real_canary"]["backend_id"] == "repo-ops::github"
    assert [step["command"] for step in report["real_steps"]] == [
        "search_tools",
        "load_tool",
        "call_tool",
    ]


def test_real_canary_blocks_when_backend_is_not_runtime_approved(tmp_path: Path) -> None:
    manifest_path = tmp_path / "router.activation.toml"
    manifest_path.write_text(
        f"""
[[backends]]
profile = "synthetic"
server = "canary"
kind = "synthetic"
command = "{sys.executable}"
args = ["{FIXTURE}", "--scenario", "normal"]
allowed_tools = ["echo"]
tool_risks = {{ echo = "read" }}

[real_canary]
profile = "repo-ops"
server = "github"
tool_query = "echo"
""",
        encoding="utf-8",
    )

    report = activation_report(manifest_path)

    assert report["ready_for_step11"] is False
    assert report["real_canary"]["status"] == "blocked"
    assert "not runtime approved" in report["real_canary"]["reason"]
    assert report["real_steps"] == []


def test_activation_rejects_manifest_secret_token_in_remote_url(tmp_path: Path) -> None:
    manifest_path = tmp_path / "router.activation.toml"
    manifest_path.write_text(
        """
[[backends]]
profile = "remote"
server = "bad"
url = "https://token@gitmcp.io/docs?token=SECRET_QUERY_VALUE"
allowed_tools = ["fetch"]
tool_risks = { fetch = "read" }
""",
        encoding="utf-8",
    )

    envelope = compile_activation(manifest_path).to_dict()
    rendered = json.dumps(envelope, sort_keys=True)

    assert envelope["ok"] is False
    assert "remote_url_has_unsafe_parts" in envelope["blocked_reasons"]
    assert "SECRET_QUERY_VALUE" not in rendered
    assert "token@" not in rendered
