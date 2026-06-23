from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from lazy_mcp_router.mcp_capability_catalog import (
    MCP_CAPABILITY_CATALOG_SCHEMA_VERSION,
    build_mcp_capability_catalog_report,
    main,
)


def _write_router_config(repo_root: Path) -> None:
    (repo_root / "router.config.toml").write_text(
        """
[router.backends."repo-ops::git-mcp"]
enabled = true
runtime_enabled = true
allowed_tools = ["fetch_generic_url_content"]
tool_risks = { fetch_generic_url_content = "read" }
required_env = ["GITHUB_TOKEN"]
env_allowlist = ["GITHUB_TOKEN"]
allow_unknown_tools = false
allow_write_tools = false

[router.backends."default::agentmemory"]
enabled = true
runtime_enabled = true
allowed_tools = ["memory_recall"]
tool_risks = { memory_recall = "read" }
required_env = []
env_allowlist = []
allow_unknown_tools = false
allow_write_tools = false
""",
        encoding="utf-8",
    )


def _write_doctor(repo_root: Path, *, failed_checks: list[str] | None = None) -> None:
    state = repo_root / "state"
    state.mkdir(exist_ok=True)
    (state / "step10.36-mcp-change-doctor.json").write_text(
        json.dumps(
            {
                "schema_version": "step10.36.mcp_change_doctor.v1",
                "status": "warn" if not failed_checks else "blocked",
                "failed_checks": failed_checks or [],
                "sop_findings": [],
                "next_recommendation": "freeze",
                "warnings": ["receipt_disk_logging_enabled"],
            }
        ),
        encoding="utf-8",
    )


def _fetcher(*, orphan: bool = False, receipt_log_enabled: bool = False):
    def fetch(url: str) -> dict[str, Any]:
        if url.endswith("/healthz"):
            return {"ok": True}
        if url.endswith("/status"):
            return {
                "router_status": "ok",
                "receipt_log_enabled": receipt_log_enabled,
                "receipt_memory_count": 4,
                "receipt_disk_count": 0,
            }
        if url.endswith("/backends"):
            return {
                "items": [
                    {
                        "backend_id": "repo-ops::git-mcp",
                        "profile": "repo-ops",
                        "server": "git-mcp",
                        "state": "HOT",
                        "trust_tier": "T5_RUNTIME_APPROVED",
                        "startup_ms": 41,
                        "call_count": 3,
                    }
                ]
            }
        if url.endswith("/capabilities"):
            backend_id = "missing::ghost" if orphan else "repo-ops::git-mcp"
            return {
                "items": [
                    {
                        "backend_id": backend_id,
                        "profile": "repo-ops",
                        "server": "git-mcp",
                        "trust_tier": "T5_RUNTIME_APPROVED",
                        "runtime_overlay": {"state": "HOT", "startup_ms": 41},
                        "declared_tools": [{"name": "fetch_generic_url_content"}],
                        "allowed_tools_count": 1,
                        "env_contract": {"env_keys": ["GITHUB_TOKEN"]},
                    }
                ]
            }
        if url.endswith("/receipts/recent"):
            return {
                "items": [
                    {
                        "receipt_id": "evt_1",
                        "backend_id": "repo-ops::git-mcp",
                        "tool_id": "repo-ops::git-mcp::fetch_generic_url_content@abc",
                        "status": "ok",
                        "latency_ms": 12,
                        "ts": 123.0,
                    }
                ]
            }
        raise AssertionError(url)

    return fetch


def test_capability_catalog_joins_backends_receipts_and_config_without_secret_values(
    tmp_path: Path,
) -> None:
    repo_root = tmp_path / "repo"
    repo_root.mkdir()
    _write_router_config(repo_root)
    _write_doctor(repo_root)

    report = build_mcp_capability_catalog_report(
        repo_root=repo_root,
        router_base_url="http://router.test",
        output_path=repo_root / "state" / "step10.37-mcp-capability-catalog.json",
        fetch_json=_fetcher(),
        now=1234.0,
        write=True,
    )

    assert report["schema_version"] == MCP_CAPABILITY_CATALOG_SCHEMA_VERSION
    assert report["status"] == "warn"
    assert report["failed_checks"] == []
    assert report["warnings"] == ["receipt_disk_logging_enabled"]
    assert report["router"]["receipt_store"] == "memory"
    assert report["capabilities"][0]["backend_id"] == "repo-ops::git-mcp"
    assert report["capabilities"][0]["name"] == "fetch_generic_url_content"
    assert report["capabilities"][0]["risk"] == "read"
    assert report["capabilities"][0]["state"] == "HOT"
    assert report["capabilities"][0]["last_receipt_id"] == "evt_1"
    assert report["capabilities"][0]["env_keys"] == ["GITHUB_TOKEN"]
    assert report["orphan_capabilities"] == []
    artifact_text = (repo_root / "state" / "step10.37-mcp-capability-catalog.json").read_text(
        encoding="utf-8"
    )
    assert "GITHUB_SECRET_VALUE" not in artifact_text


def test_capability_catalog_marks_orphans_without_blocking_when_labeled(tmp_path: Path) -> None:
    repo_root = tmp_path / "repo"
    repo_root.mkdir()
    _write_router_config(repo_root)
    _write_doctor(repo_root)

    report = build_mcp_capability_catalog_report(
        repo_root=repo_root,
        router_base_url="http://router.test",
        output_path=repo_root / "state" / "catalog.json",
        fetch_json=_fetcher(orphan=True),
        now=1234.0,
        write=False,
    )

    assert report["status"] == "warn"
    assert report["failed_checks"] == []
    assert report["orphan_capabilities"][0]["backend_id"] == "missing::ghost"
    assert "orphan_capabilities_present" in report["warnings"]


def test_capability_catalog_blocks_when_required_router_endpoint_unavailable(
    tmp_path: Path,
) -> None:
    repo_root = tmp_path / "repo"
    repo_root.mkdir()
    _write_router_config(repo_root)
    _write_doctor(repo_root)

    def fetch(url: str) -> dict[str, Any]:
        if url.endswith("/healthz") or url.endswith("/status") or url.endswith("/receipts/recent"):
            return {}
        raise RuntimeError("endpoint unavailable with SECRET_VALUE")

    report = build_mcp_capability_catalog_report(
        repo_root=repo_root,
        router_base_url="http://router.test",
        output_path=repo_root / "state" / "catalog.json",
        fetch_json=fetch,
        write=False,
    )

    assert report["status"] == "blocked"
    assert "router_capabilities_readable" in report["failed_checks"]
    assert "router_backends_readable" in report["failed_checks"]
    assert "SECRET_VALUE" not in str(report)


def test_capability_catalog_cli_dry_run_does_not_write(tmp_path: Path, capsys) -> None:
    repo_root = tmp_path / "repo"
    repo_root.mkdir()
    _write_router_config(repo_root)
    _write_doctor(repo_root)
    output = repo_root / "state" / "catalog.json"

    code = main(
        [
            "--repo-root",
            str(repo_root),
            "--router-url",
            "http://router.test",
            "--output",
            str(output),
            "--dry-run",
            "--pretty",
        ],
        fetch_json=_fetcher(),
    )

    captured = capsys.readouterr()
    assert code == 0
    assert '"schema_version": "step10.37.mcp_capability_catalog.v1"' in captured.out
    assert not output.exists()
