from __future__ import annotations

import json
from pathlib import Path

from lazy_mcp_router.mcp_profile_manager import (
    MCP_BROWSER_PROFILE_POST_APPLY_SCHEMA_VERSION,
    MCP_PROFILE_MANAGER_SCHEMA_VERSION,
    build_browser_profile_post_apply_smoke_report,
    build_mcp_profile_inventory_graph_report,
    build_mcp_profile_manager_dry_run_report,
    main_manager,
)


def _write_codex_profiles(codex_dir: Path) -> None:
    codex_dir.mkdir(parents=True)
    (codex_dir / "config.toml").write_text(
        """
[mcp_servers.lazy-mcp-router]
command = "/home/crazy/lazy-mcp-router/scripts/lazy-mcp-router-http"
""",
        encoding="utf-8",
    )
    (codex_dir / "browser.config.toml").write_text(
        """
[mcp_servers.git-mcp]
command = "npx"
args = ["-y", "git-mcp"]

[mcp_servers.chrome-devtools]
command = "npx"
args = ["-y", "chrome-devtools-mcp"]

[mcp_servers.playwright]
command = "npx"
args = ["-y", "@playwright/mcp"]
""",
        encoding="utf-8",
    )
    (codex_dir / "crypto-intel.config.toml").write_text(
        """
[mcp_servers.git-mcp]
command = "npx"
args = ["-y", "git-mcp"]

[mcp_servers.twitter]
command = "npx"
args = ["-y", "twitter-mcp"]
env = { TWITTER_TOKEN = "SECRET_VALUE_SHOULD_NOT_LEAK" }
""",
        encoding="utf-8",
    )
    (codex_dir / "repo-ops.config.toml").write_text(
        """
[mcp_servers.github]
command = "npx"
args = ["-y", "github-mcp"]

[mcp_servers.lazy-mcp-router]
command = "/home/crazy/lazy-mcp-router/scripts/lazy-mcp-router-http"
""",
        encoding="utf-8",
    )


def _write_policy(path: Path) -> None:
    path.write_text(
        """
schema_version = "lazy_mcp_router_profile_manager_policy.v1"

[profiles.default]
mode = "managed"
target_servers = ["lazy-mcp-router"]

[profiles.browser]
mode = "managed"
target_servers = ["chrome-devtools", "playwright", "lazy-mcp-router"]
keep_direct = ["chrome-devtools", "playwright"]
reason = "browser tools stay direct"

[profiles.repo-ops]
mode = "managed"
target_servers = ["github", "lazy-mcp-router"]

[profiles.crypto-intel]
mode = "observed_only"
reason = "high risk"
""",
        encoding="utf-8",
    )


def _write_browser_post_cutover_profile(codex_dir: Path) -> None:
    (codex_dir / "browser.config.toml").write_text(
        """
[mcp_servers.lazy-mcp-router]
command = "/home/crazy/lazy-mcp-router/scripts/lazy-mcp-router-http"

[mcp_servers.chrome-devtools]
command = "npx"
args = ["-y", "chrome-devtools-mcp"]

[mcp_servers.playwright]
command = "npx"
args = ["-y", "@playwright/mcp"]
""",
        encoding="utf-8",
    )


def _write_doctor(repo_root: Path, *, failed_checks: list[str] | None = None) -> None:
    state = repo_root / "state"
    state.mkdir(parents=True, exist_ok=True)
    (state / "step10.36-mcp-change-doctor.json").write_text(
        json.dumps(
            {
                "schema_version": "step10.36.mcp_change_doctor.v1",
                "status": "warn" if not failed_checks else "blocked",
                "failed_checks": failed_checks or [],
                "warnings": ["receipt_disk_logging_enabled"],
            }
        ),
        encoding="utf-8",
    )


def _write_catalog(repo_root: Path, *, status: str = "verified") -> None:
    state = repo_root / "state"
    state.mkdir(parents=True, exist_ok=True)
    (state / "step10.49-mcp-capability-catalog-v1.json").write_text(
        json.dumps(
            {
                "schema_version": "step10.49.mcp_capability_catalog_v1.v1",
                "status": status,
                "failed_checks": [] if status != "blocked" else ["router_backends_readable"],
                "warnings": [],
                "summary": {"tool_count": 16, "backend_count": 4},
            }
        ),
        encoding="utf-8",
    )


def test_profile_manager_dry_run_flags_browser_drift_and_observed_only(
    tmp_path: Path,
) -> None:
    repo_root = tmp_path / "repo"
    codex_dir = tmp_path / ".codex"
    repo_root.mkdir()
    _write_codex_profiles(codex_dir)
    _write_policy(repo_root / "profile-manager.policy.toml")
    _write_doctor(repo_root)
    _write_catalog(repo_root)
    inventory_path = repo_root / "state" / "step10.51.json"
    build_mcp_profile_inventory_graph_report(
        codex_dir=codex_dir,
        output_path=inventory_path,
        write=True,
    )

    report = build_mcp_profile_manager_dry_run_report(
        repo_root=repo_root,
        codex_dir=codex_dir,
        policy_path=repo_root / "profile-manager.policy.toml",
        inventory_path=inventory_path,
        output_path=repo_root / "state" / "step10.52.json",
        write=True,
        now=1234.0,
    )

    assert report["schema_version"] == MCP_PROFILE_MANAGER_SCHEMA_VERSION
    assert report["status"] == "warn"
    assert report["failed_checks"] == []
    by_profile = {row["profile"]: row for row in report["profiles"]}
    assert by_profile["default"]["drift"] is False
    assert by_profile["browser"]["would_add"] == ["lazy-mcp-router"]
    assert by_profile["browser"]["would_remove"] == ["git-mcp"]
    assert by_profile["browser"]["would_keep"] == ["chrome-devtools", "playwright"]
    assert by_profile["browser"]["ready_to_apply"] is True
    assert by_profile["crypto-intel"]["mode"] == "observed_only"
    assert by_profile["crypto-intel"]["would_add"] == []
    assert by_profile["crypto-intel"]["would_remove"] == []
    assert by_profile["crypto-intel"]["would_not_touch"] == ["git-mcp", "twitter"]
    assert report["summary"]["drift_profiles"] == ["browser"]
    assert report["summary"]["ready_action_count"] == 1
    text = (repo_root / "state" / "step10.52.json").read_text(encoding="utf-8")
    assert "SECRET_VALUE_SHOULD_NOT_LEAK" not in text
    assert "TWITTER_TOKEN" in text


def test_profile_manager_blocks_when_doctor_failed(tmp_path: Path) -> None:
    repo_root = tmp_path / "repo"
    codex_dir = tmp_path / ".codex"
    repo_root.mkdir()
    _write_codex_profiles(codex_dir)
    _write_policy(repo_root / "profile-manager.policy.toml")
    _write_doctor(repo_root, failed_checks=["default_surface"])
    _write_catalog(repo_root)

    report = build_mcp_profile_manager_dry_run_report(
        repo_root=repo_root,
        codex_dir=codex_dir,
        policy_path=repo_root / "profile-manager.policy.toml",
        output_path=repo_root / "state" / "unused.json",
        write=False,
    )

    assert report["status"] == "blocked"
    assert "doctor_has_no_failed_checks" in report["failed_checks"]
    assert all(row["ready_to_apply"] is False for row in report["profiles"])


def test_profile_manager_blocks_when_catalog_blocked(tmp_path: Path) -> None:
    repo_root = tmp_path / "repo"
    codex_dir = tmp_path / ".codex"
    repo_root.mkdir()
    _write_codex_profiles(codex_dir)
    _write_policy(repo_root / "profile-manager.policy.toml")
    _write_doctor(repo_root)
    _write_catalog(repo_root, status="blocked")

    report = build_mcp_profile_manager_dry_run_report(
        repo_root=repo_root,
        codex_dir=codex_dir,
        policy_path=repo_root / "profile-manager.policy.toml",
        output_path=repo_root / "state" / "unused.json",
        write=False,
    )

    assert report["status"] == "blocked"
    assert "catalog_not_blocked" in report["failed_checks"]


def test_profile_manager_cli_dry_run_does_not_write_artifact(tmp_path: Path, capsys) -> None:
    repo_root = tmp_path / "repo"
    codex_dir = tmp_path / ".codex"
    repo_root.mkdir()
    _write_codex_profiles(codex_dir)
    _write_policy(repo_root / "profile-manager.policy.toml")
    _write_doctor(repo_root)
    _write_catalog(repo_root)
    output = repo_root / "state" / "dry-run.json"

    code = main_manager(
        [
            "--repo-root",
            str(repo_root),
            "--codex-dir",
            str(codex_dir),
            "--output",
            str(output),
            "--dry-run",
            "--pretty",
        ]
    )

    captured = capsys.readouterr()
    assert code == 0
    assert '"schema_version": "step10.52.mcp_profile_manager_dry_run.v1"' in captured.out
    assert not output.exists()


def test_browser_profile_post_apply_smoke_reports_no_drift(tmp_path: Path) -> None:
    repo_root = tmp_path / "repo"
    codex_dir = tmp_path / ".codex"
    repo_root.mkdir()
    _write_codex_profiles(codex_dir)
    _write_browser_post_cutover_profile(codex_dir)
    _write_policy(repo_root / "profile-manager.policy.toml")
    _write_doctor(repo_root)
    _write_catalog(repo_root)

    report = build_browser_profile_post_apply_smoke_report(
        repo_root=repo_root,
        codex_dir=codex_dir,
        policy_path=repo_root / "profile-manager.policy.toml",
        output_path=repo_root / "state" / "step10.52C.json",
        run_codex_cli=False,
        now=1234.0,
    )

    assert report["schema_version"] == MCP_BROWSER_PROFILE_POST_APPLY_SCHEMA_VERSION
    assert report["failed_checks"] == []
    assert report["browser_servers"] == ["chrome-devtools", "lazy-mcp-router", "playwright"]
    assert report["default_servers"] == ["lazy-mcp-router"]
    assert report["profile_manager_summary"]["drift_count"] == 0
    assert report["profile_manager_summary"]["ready_action_count"] == 0
    text = (repo_root / "state" / "step10.52C.json").read_text(encoding="utf-8")
    assert "SECRET_VALUE_SHOULD_NOT_LEAK" not in text
    assert "codex_mcp_profile_cli_skipped" in text


def test_browser_profile_post_apply_smoke_warns_when_codex_cli_hides_direct_tools(
    tmp_path: Path,
) -> None:
    repo_root = tmp_path / "repo"
    codex_dir = tmp_path / ".codex"
    repo_root.mkdir()
    _write_codex_profiles(codex_dir)
    _write_browser_post_cutover_profile(codex_dir)
    _write_policy(repo_root / "profile-manager.policy.toml")
    _write_doctor(repo_root)
    _write_catalog(repo_root)

    report = build_browser_profile_post_apply_smoke_report(
        repo_root=repo_root,
        codex_dir=codex_dir,
        policy_path=repo_root / "profile-manager.policy.toml",
        output_path=repo_root / "state" / "step10.52C.json",
        codex_cli_result={
            "status": "ok",
            "command": ["codex", "-p", "browser", "mcp", "list"],
            "returncode": 0,
            "stdout": "lazy-mcp-router\n",
            "stderr": "",
        },
        now=1234.0,
    )

    assert report["failed_checks"] == []
    assert "codex_mcp_profile_direct_tools_not_visible" in report["warnings"]
    assert report["codex_cli"]["visible_expected_servers"] == ["lazy-mcp-router"]
    assert report["codex_cli"]["missing_expected_servers"] == [
        "chrome-devtools",
        "playwright",
    ]
