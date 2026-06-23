from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from lazy_mcp_router.mcp_receipt_inspector import (
    MCP_RECEIPT_INSPECTOR_SCHEMA_VERSION,
    build_mcp_receipt_inspector_report,
    main,
)


def _write_receipts(path: Path) -> None:
    rows = [
        {
            "receipt_id": "evt_load",
            "kind": "load",
            "backend_id": "repo-ops::git-mcp",
            "tool_id": None,
            "status": "hot",
            "latency_ms": 41,
            "failure_reason": None,
            "redaction_status": "clean",
            "input_hash": None,
            "output_hash": None,
            "ts": 100.0,
        },
        {
            "receipt_id": "evt_call",
            "kind": "call",
            "backend_id": "repo-ops::git-mcp",
            "tool_id": "repo-ops::git-mcp::fetch@abc",
            "status": "ok",
            "latency_ms": 12,
            "failure_reason": None,
            "redaction_status": "hit",
            "input_hash": "sha256:aaa",
            "output_hash": "sha256:bbb",
            "detail": {"input": {"Authorization": "Bearer sk-live-abcdef123456"}},
            "ts": 110.0,
        },
        {
            "receipt_id": "evt_fail",
            "kind": "call",
            "backend_id": "default::agentmemory",
            "tool_id": "default::agentmemory::memory_recall@abc",
            "status": "error",
            "latency_ms": 99,
            "failure_reason": "upstream SECRET_VALUE failure",
            "redaction_status": "hit",
            "input_hash": "sha256:ccc",
            "output_hash": None,
            "ts": 120.0,
        },
    ]
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        "\n".join(json.dumps(row, sort_keys=True) for row in rows) + "\n{bad-json\n",
        encoding="utf-8",
    )


def test_receipt_inspector_filters_disk_receipts_without_raw_payload(tmp_path: Path) -> None:
    receipt_path = tmp_path / "receipts.jsonl"
    _write_receipts(receipt_path)

    report = build_mcp_receipt_inspector_report(
        receipt_path=receipt_path,
        output_path=tmp_path / "state" / "step10.48.json",
        backend_id="repo-ops::git-mcp",
        kind="call",
        recent=10,
        now=200.0,
        write=True,
    )

    assert report["schema_version"] == MCP_RECEIPT_INSPECTOR_SCHEMA_VERSION
    assert report["status"] == "warn"
    assert report["failed_checks"] == []
    assert report["warnings"] == ["corrupt_jsonl_line:4"]
    assert report["summary"]["source"] == "disk"
    assert report["summary"]["matched"] == 1
    assert report["items"][0]["receipt_id"] == "evt_call"
    assert report["items"][0]["input_hash"] == "sha256:aaa"
    artifact_text = (tmp_path / "state" / "step10.48.json").read_text(encoding="utf-8")
    assert "sk-live" not in artifact_text
    assert "Authorization" not in artifact_text


def test_receipt_inspector_merges_router_recent_and_scrubs_failure_reason(
    tmp_path: Path,
) -> None:
    receipt_path = tmp_path / "receipts.jsonl"
    _write_receipts(receipt_path)

    def fetch(url: str) -> dict[str, Any]:
        assert url.endswith("/receipts/recent")
        return {
            "items": [
                {
                    "receipt_id": "evt_router",
                    "kind": "call",
                    "backend_id": "repo-ops::git-mcp",
                    "tool_id": "repo-ops::git-mcp::fetch@abc",
                    "status": "error",
                    "latency_ms": 50,
                    "failure_reason": "contains ghp_abcdef123456",
                    "redaction_status": "hit",
                    "ts": 130.0,
                }
            ]
        }

    report = build_mcp_receipt_inspector_report(
        receipt_path=receipt_path,
        router_base_url="http://router.test",
        output_path=tmp_path / "step10.48.json",
        status="error",
        recent=10,
        fetch_json=fetch,
        write=False,
    )

    assert report["status"] == "warn"
    assert report["summary"]["source"] == "mixed"
    assert report["summary"]["matched"] == 2
    assert report["summary"]["failure_count"] == 2
    assert "ghp_" not in json.dumps(report)
    assert any(item["receipt_id"] == "evt_router" for item in report["items"])


def test_receipt_inspector_since_and_receipt_id_filters(tmp_path: Path) -> None:
    receipt_path = tmp_path / "receipts.jsonl"
    _write_receipts(receipt_path)

    since_report = build_mcp_receipt_inspector_report(
        receipt_path=receipt_path,
        output_path=tmp_path / "unused.json",
        since="90",
        now=200.0,
        write=False,
    )
    assert [item["receipt_id"] for item in since_report["items"]] == ["evt_call", "evt_fail"]

    one_report = build_mcp_receipt_inspector_report(
        receipt_path=receipt_path,
        output_path=tmp_path / "unused.json",
        receipt_id="evt_load",
        write=False,
    )
    assert [item["receipt_id"] for item in one_report["items"]] == ["evt_load"]


def test_receipt_inspector_blocks_when_no_source_available(tmp_path: Path) -> None:
    report = build_mcp_receipt_inspector_report(
        receipt_path=tmp_path / "missing.jsonl",
        output_path=tmp_path / "unused.json",
        write=False,
    )

    assert report["status"] == "blocked"
    assert report["failed_checks"] == ["source_available"]
    assert "receipt_file_missing" in report["warnings"]


def test_receipt_inspector_cli_dry_run_does_not_write(tmp_path: Path, capsys) -> None:
    receipt_path = tmp_path / "receipts.jsonl"
    _write_receipts(receipt_path)
    output = tmp_path / "step10.48.json"

    code = main(
        [
            "--receipt-path",
            str(receipt_path),
            "--output",
            str(output),
            "--backend-id",
            "repo-ops::git-mcp",
            "--dry-run",
            "--pretty",
        ]
    )

    assert code == 0
    assert '"schema_version": "step10.48.mcp_receipt_inspector.v1"' in capsys.readouterr().out
    assert not output.exists()
