from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from lazy_mcp_router.mcp_capability_catalog_v1 import (
    MCP_CAPABILITY_CATALOG_V1_SCHEMA_VERSION,
    build_mcp_capability_catalog_v1_report,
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
""",
        encoding="utf-8",
    )


def _write_doctor(repo_root: Path) -> None:
    state = repo_root / "state"
    state.mkdir(exist_ok=True)
    (state / "step10.36-mcp-change-doctor.json").write_text(
        json.dumps(
            {
                "schema_version": "step10.36.mcp_change_doctor.v1",
                "status": "warn",
                "failed_checks": [],
                "warnings": ["receipt_disk_logging_enabled"],
                "next_recommendation": "freeze",
            }
        ),
        encoding="utf-8",
    )


def _write_receipts(path: Path) -> None:
    rows = [
        {
            "receipt_id": "evt_schema",
            "kind": "schema",
            "backend_id": "repo-ops::git-mcp",
            "tool_id": "repo-ops::git-mcp::fetch_generic_url_content@abc",
            "status": "ok",
            "latency_ms": 12,
            "ts": 100.0,
        },
        {
            "receipt_id": "evt_call",
            "kind": "call",
            "backend_id": "repo-ops::git-mcp",
            "tool_id": "repo-ops::git-mcp::fetch_generic_url_content@abc",
            "status": "ok",
            "latency_ms": 44,
            "failure_reason": "Bearer sk-should-not-leak",
            "ts": 110.0,
        },
    ]
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        "\n".join(json.dumps(row, sort_keys=True) for row in rows) + "\n",
        encoding="utf-8",
    )


def _fetcher(*, orphan: bool = False, tools: bool = True):
    def fetch(url: str) -> dict[str, Any]:
        if url.endswith("/healthz"):
            return {"status": "ok"}
        if url.endswith("/status"):
            return {
                "router_status": "ok",
                "receipt_log_enabled": True,
                "receipt_memory_count": 1,
                "receipt_disk_count": 2,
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
                        "failure_count": 0,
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
                        "runtime_overlay": {"state": "HOT"},
                        "declared_tools": [{"name": "fetch_generic_url_content"}],
                        "env_contract": {"env_keys": ["GITHUB_TOKEN"]},
                    }
                ]
            }
        if url.endswith("/tools"):
            if not tools:
                raise RuntimeError("tools endpoint missing SECRET_VALUE")
            return {
                "items": [
                    {
                        "tool_id": "repo-ops::git-mcp::fetch_generic_url_content@abc",
                        "display": "git-mcp.fetch_generic_url_content",
                        "backend_id": "repo-ops::git-mcp",
                        "profile": "repo-ops",
                        "server": "git-mcp",
                        "name": "fetch_generic_url_content",
                        "state": "HOT",
                        "risk": "read",
                        "requires_auth": False,
                        "source": "declared",
                        "schema_cached": True,
                    }
                ]
            }
        if url.endswith("/receipts/recent"):
            return {
                "items": [
                    {
                        "receipt_id": "evt_call",
                        "kind": "call",
                        "backend_id": "repo-ops::git-mcp",
                        "tool_id": "repo-ops::git-mcp::fetch_generic_url_content@abc",
                        "status": "ok",
                        "latency_ms": 44,
                        "ts": 110.0,
                    }
                ]
            }
        raise AssertionError(url)

    return fetch


def test_catalog_v1_joins_tools_backends_receipts_and_filters(tmp_path: Path) -> None:
    repo_root = tmp_path / "repo"
    repo_root.mkdir()
    _write_router_config(repo_root)
    _write_doctor(repo_root)
    receipt_path = repo_root / "state" / "receipts" / "router-receipts.jsonl"
    _write_receipts(receipt_path)

    report = build_mcp_capability_catalog_v1_report(
        repo_root=repo_root,
        router_base_url="http://router.test",
        output_path=repo_root / "state" / "step10.49.json",
        receipt_path=receipt_path,
        query="fetch",
        fetch_json=_fetcher(),
        now=1234.0,
        write=True,
    )

    assert report["schema_version"] == MCP_CAPABILITY_CATALOG_V1_SCHEMA_VERSION
    assert report["status"] == "verified"
    assert report["failed_checks"] == []
    assert report["summary"]["receipt_source"] == "mixed"
    assert report["summary"]["tool_count"] == 1
    assert report["items"][0]["backend_id"] == "repo-ops::git-mcp"
    assert report["items"][0]["risk"] == "read"
    assert report["items"][0]["last_receipt_id"] == "evt_call"
    assert report["items"][0]["receipt_source"] == "mixed"
    assert report["items"][0]["env_keys"] == ["GITHUB_TOKEN"]
    artifact_text = (repo_root / "state" / "step10.49.json").read_text(encoding="utf-8")
    assert "sk-should-not-leak" not in artifact_text


def test_catalog_v1_marks_orphans_and_falls_back_when_tools_unavailable(tmp_path: Path) -> None:
    repo_root = tmp_path / "repo"
    repo_root.mkdir()
    _write_router_config(repo_root)
    _write_doctor(repo_root)
    receipt_path = repo_root / "state" / "receipts" / "router-receipts.jsonl"
    _write_receipts(receipt_path)

    report = build_mcp_capability_catalog_v1_report(
        repo_root=repo_root,
        router_base_url="http://router.test",
        output_path=repo_root / "state" / "unused.json",
        receipt_path=receipt_path,
        fetch_json=_fetcher(orphan=True, tools=False),
        write=False,
    )

    assert report["status"] == "warn"
    assert report["failed_checks"] == []
    assert report["orphan_capabilities"][0]["backend_id"] == "missing::ghost"
    assert "orphan_capabilities_present" in report["warnings"]
    assert "router_tools_unavailable_used_capability_fallback" in report["warnings"]
    assert "SECRET_VALUE" not in json.dumps(report)


def test_catalog_v1_blocks_when_required_endpoints_fail(tmp_path: Path) -> None:
    repo_root = tmp_path / "repo"
    repo_root.mkdir()
    _write_router_config(repo_root)
    _write_doctor(repo_root)

    def fetch(url: str) -> dict[str, Any]:
        if url.endswith("/healthz") or url.endswith("/status") or url.endswith("/receipts/recent"):
            return {}
        raise RuntimeError("endpoint unavailable with SECRET_VALUE")

    report = build_mcp_capability_catalog_v1_report(
        repo_root=repo_root,
        router_base_url="http://router.test",
        output_path=repo_root / "state" / "unused.json",
        receipt_path=repo_root / "missing.jsonl",
        fetch_json=fetch,
        write=False,
    )

    assert report["status"] == "blocked"
    assert "router_capabilities_readable" in report["failed_checks"]
    assert "router_backends_readable" in report["failed_checks"]
    assert "SECRET_VALUE" not in json.dumps(report)


def test_catalog_v1_cli_dry_run_does_not_write(tmp_path: Path, capsys) -> None:
    repo_root = tmp_path / "repo"
    repo_root.mkdir()
    _write_router_config(repo_root)
    _write_doctor(repo_root)
    receipt_path = repo_root / "state" / "receipts" / "router-receipts.jsonl"
    _write_receipts(receipt_path)
    output = repo_root / "state" / "catalog.json"

    code = main(
        [
            "--repo-root",
            str(repo_root),
            "--router-url",
            "http://router.test",
            "--receipt-path",
            str(receipt_path),
            "--output",
            str(output),
            "--query",
            "git",
            "--dry-run",
            "--pretty",
        ],
        fetch_json=_fetcher(),
    )

    captured = capsys.readouterr()
    assert code == 0
    assert '"schema_version": "step10.49.mcp_capability_catalog_v1.v1"' in captured.out
    assert not output.exists()
