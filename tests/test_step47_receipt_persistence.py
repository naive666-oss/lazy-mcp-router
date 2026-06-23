from __future__ import annotations

import json
import stat
import sys
from pathlib import Path
from typing import Any

from lazy_mcp_router.audit import AuditLog
from lazy_mcp_router.codex_config import CodexScanResult
from lazy_mcp_router.models import BackendConfig
from lazy_mcp_router.receipt_persistence import (
    RECEIPT_PERSISTENCE_SCHEMA_VERSION,
    build_receipt_persistence_report,
    main,
)
from lazy_mcp_router.router import LazyMcpRouter
from lazy_mcp_router.router_config import load_router_config
from lazy_mcp_router.router_factory import build_router_from_scan

FIXTURE = Path(__file__).parent / "fixtures" / "fake_mcp_server.py"


def _write_config(repo_root: Path) -> None:
    (repo_root / "router.config.toml").write_text(
        """
[router]
adapter_allowlist = ["direct_stdio"]

[router.receipts]
enabled = true
path = "state/receipts/test-receipts.jsonl"
memory_limit = 3
max_disk_receipts = 7
max_file_bytes = 2048
file_mode = "600"
""",
        encoding="utf-8",
    )


def _backend() -> BackendConfig:
    return BackendConfig(
        profile="test",
        server="repo",
        command=[sys.executable, str(FIXTURE), "--scenario", "normal"],
        allowed_tools={"echo"},
        declared_tools=[
            {
                "name": "echo",
                "description": "receipt persistence test tool",
                "risk": "read",
                "inputSchema": {"type": "object"},
            }
        ],
        startup_timeout_s=0.5,
        call_timeout_s=0.5,
        idle_ttl_s=0.2,
    )


def test_router_config_parses_receipt_settings(tmp_path: Path) -> None:
    repo_root = tmp_path / "repo"
    repo_root.mkdir()
    _write_config(repo_root)

    settings = load_router_config(repo_root / "router.config.toml")

    assert settings.receipts.enabled is True
    assert settings.receipts.path == Path("state/receipts/test-receipts.jsonl")
    assert settings.receipts.memory_limit == 3
    assert settings.receipts.max_disk_receipts == 7
    assert settings.receipts.max_file_bytes == 2048
    assert settings.receipts.file_mode == "600"


def test_factory_uses_receipt_settings_without_secret_values(tmp_path: Path) -> None:
    repo_root = tmp_path / "repo"
    repo_root.mkdir()
    _write_config(repo_root)
    settings = load_router_config(repo_root / "router.config.toml")
    router = build_router_from_scan(
        CodexScanResult(backends=[], diagnostics=[], auto_rules=[]),
        settings,
        config_dir=repo_root,
    )
    try:
        stats = router.status()
    finally:
        router.close()

    assert stats["receipt_log_enabled"] is True
    assert stats["receipt_log_path"] == str(repo_root / "state/receipts/test-receipts.jsonl")
    assert "SECRET_VALUE" not in json.dumps(stats)


def test_audit_log_chmods_limits_and_keeps_receipts_zero_content(tmp_path: Path) -> None:
    receipt_path = tmp_path / "receipts.jsonl"
    audit = AuditLog(
        receipt_path,
        memory_limit=2,
        max_disk_receipts=10,
        max_file_bytes=900,
        file_mode="600",
    )
    router = LazyMcpRouter([_backend()], audit=audit)
    try:
        tool_id = router.search_tools("echo")[0]["tool_id"]
        router.call_tool(
            tool_id,
            {
                "message": "SECRET_VALUE should never be written",
                "Authorization": "Bearer sk-live-abcdef123456",
            },
        )
    finally:
        router.close()

    mode = stat.S_IMODE(receipt_path.stat().st_mode)
    text = receipt_path.read_text(encoding="utf-8")
    assert mode == 0o600
    assert "SECRET_VALUE" not in text
    assert "sk-live" not in text
    assert '"detail": {}' in text
    assert audit.stats()["receipt_disk_count"] >= 1


def test_receipt_persistence_report_warns_until_live_router_uses_disk_log(
    tmp_path: Path,
) -> None:
    repo_root = tmp_path / "repo"
    repo_root.mkdir()
    _write_config(repo_root)

    def fetch(url: str) -> dict[str, Any]:
        assert url.endswith("/status")
        return {
            "router_status": "ok",
            "receipt_log_enabled": False,
            "receipt_disk_count": 0,
            "receipt_memory_count": 3,
            "receipt_log_path": None,
        }

    report = build_receipt_persistence_report(
        repo_root=repo_root,
        router_base_url="http://router.test",
        output_path=repo_root / "state" / "step10.47.json",
        fetch_json=fetch,
        now=123.0,
        write=True,
    )

    assert report["schema_version"] == RECEIPT_PERSISTENCE_SCHEMA_VERSION
    assert report["status"] == "warn"
    assert report["failed_checks"] == []
    assert "router_receipt_logging_not_active" in report["warnings"]
    assert report["config"]["receipt_path"].endswith("state/receipts/test-receipts.jsonl")
    assert "SECRET_VALUE" not in (repo_root / "state" / "step10.47.json").read_text(
        encoding="utf-8"
    )


def test_receipt_persistence_cli_dry_run_does_not_write(tmp_path: Path, capsys) -> None:
    repo_root = tmp_path / "repo"
    repo_root.mkdir()
    _write_config(repo_root)
    output = repo_root / "state" / "step10.47.json"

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
        fetch_json=lambda _url: {"router_status": "ok", "receipt_log_enabled": True},
    )

    assert code == 0
    assert '"schema_version": "step10.47.receipt_persistence.v1"' in capsys.readouterr().out
    assert not output.exists()
