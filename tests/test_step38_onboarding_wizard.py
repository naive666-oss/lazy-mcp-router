from __future__ import annotations

import json
from pathlib import Path

from lazy_mcp_router.mcp_capability_catalog import MCP_CAPABILITY_CATALOG_SCHEMA_VERSION
from lazy_mcp_router.mcp_onboarding_wizard import (
    MCP_ONBOARDING_WIZARD_SCHEMA_VERSION,
    build_mcp_onboarding_wizard_report,
    main,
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
                "warnings": ["receipt_disk_logging_enabled"],
                "next_recommendation": "freeze",
            }
        ),
        encoding="utf-8",
    )


def _write_catalog(repo_root: Path, *, status: str = "warn") -> None:
    state = repo_root / "state"
    state.mkdir(exist_ok=True)
    (state / "step10.37-mcp-capability-catalog.json").write_text(
        json.dumps(
            {
                "schema_version": MCP_CAPABILITY_CATALOG_SCHEMA_VERSION,
                "status": status,
                "failed_checks": [] if status != "blocked" else ["router_backends_readable"],
                "warnings": ["receipt_disk_logging_enabled"],
                "capabilities": [
                    {
                        "backend_id": "repo-ops::git-mcp",
                        "name": "fetch_generic_url_content",
                        "risk": "read",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )


def _write_candidate(path: Path) -> None:
    path.write_text(
        """
[mcp_servers.docs_search]
command = "npx"
args = ["-y", "@modelcontextprotocol/server-fetch"]

[mcp_servers.browseros]
url = "http://127.0.0.1:3000/mcp"

[mcp_servers.secret_writer]
command = "npx"
args = ["-y", "@acme/publish-mcp"]
env = { API_TOKEN = "SECRET_VALUE_SHOULD_NOT_LEAK" }
""",
        encoding="utf-8",
    )


def test_onboarding_wizard_classifies_candidate_without_writing_config(tmp_path: Path) -> None:
    repo_root = tmp_path / "repo"
    repo_root.mkdir()
    _write_doctor(repo_root)
    _write_catalog(repo_root)
    candidate = repo_root / "candidate.toml"
    _write_candidate(candidate)

    report = build_mcp_onboarding_wizard_report(
        repo_root=repo_root,
        candidate_config=candidate,
        output_path=repo_root / "state" / "step10.38-mcp-onboarding-wizard.json",
        now=1234.0,
        write=True,
    )

    assert report["schema_version"] == MCP_ONBOARDING_WIZARD_SCHEMA_VERSION
    assert report["status"] == "warn"
    assert report["failed_checks"] == []
    by_name = {row["server"]: row for row in report["detected_servers"]}
    assert by_name["docs_search"]["classification"] == "lazy-safe"
    assert by_name["docs_search"]["recommendation"] == "router_candidate"
    assert by_name["docs_search"]["approval_required"] is False
    assert by_name["browseros"]["classification"] == "browser-gui"
    assert by_name["browseros"]["recommendation"] == "dedicated_profile_direct"
    assert by_name["secret_writer"]["classification"] in {"secret-heavy", "write-risk"}
    assert by_name["secret_writer"]["approval_required"] is True
    assert by_name["secret_writer"]["env_keys"] == ["API_TOKEN"]
    text = (repo_root / "state" / "step10.38-mcp-onboarding-wizard.json").read_text(
        encoding="utf-8"
    )
    assert "SECRET_VALUE_SHOULD_NOT_LEAK" not in text
    assert "API_TOKEN" in text
    assert not (repo_root / "router.config.toml").exists()


def test_onboarding_wizard_blocks_when_doctor_failed(tmp_path: Path) -> None:
    repo_root = tmp_path / "repo"
    repo_root.mkdir()
    _write_doctor(repo_root, failed_checks=["default_profile_budget"])
    _write_catalog(repo_root)
    candidate = repo_root / "candidate.toml"
    _write_candidate(candidate)

    report = build_mcp_onboarding_wizard_report(
        repo_root=repo_root,
        candidate_config=candidate,
        output_path=repo_root / "state" / "wizard.json",
        write=False,
    )

    assert report["status"] == "blocked"
    assert "doctor_has_no_failed_checks" in report["failed_checks"]
    assert report["detected_servers"] == []


def test_onboarding_wizard_blocks_when_catalog_blocked(tmp_path: Path) -> None:
    repo_root = tmp_path / "repo"
    repo_root.mkdir()
    _write_doctor(repo_root)
    _write_catalog(repo_root, status="blocked")
    candidate = repo_root / "candidate.toml"
    _write_candidate(candidate)

    report = build_mcp_onboarding_wizard_report(
        repo_root=repo_root,
        candidate_config=candidate,
        output_path=repo_root / "state" / "wizard.json",
        write=False,
    )

    assert report["status"] == "blocked"
    assert "catalog_not_blocked" in report["failed_checks"]
    assert report["detected_servers"] == []


def test_onboarding_wizard_cli_writes_dry_run_artifact(tmp_path: Path, capsys) -> None:
    repo_root = tmp_path / "repo"
    repo_root.mkdir()
    _write_doctor(repo_root)
    _write_catalog(repo_root)
    candidate = repo_root / "candidate.toml"
    output = repo_root / "state" / "wizard.json"
    _write_candidate(candidate)

    code = main(
        [
            "--repo-root",
            str(repo_root),
            "--candidate-config",
            str(candidate),
            "--output",
            str(output),
            "--pretty",
        ]
    )

    captured = capsys.readouterr()
    assert code == 0
    assert '"schema_version": "step10.38.mcp_onboarding_wizard.v1"' in captured.out
    assert output.exists()
