from __future__ import annotations

import json
import tomllib
from pathlib import Path
from typing import Any

from lazy_mcp_router.cli import run_cli
from lazy_mcp_router.l4_doctor import L4_DOCTOR_SCHEMA_VERSION, build_l4_doctor_report
from lazy_mcp_router.mcp_profile_manager import build_mcp_profile_manager_apply_report
from lazy_mcp_router.policy_pack import classify_server


def _doctor_report(status: str = "verified") -> dict[str, Any]:
    return {
        "status": status,
        "failed_checks": [] if status != "blocked" else ["default_exact_surface"],
        "warnings": [],
        "default_mcp_servers": ["lazy-mcp-router"],
        "router": {"backend_count": 2, "failed_or_blocked_backend_ids": []},
        "pj_monitor": {"status": "ok", "default_enabled_count": 1},
    }


def _catalog_report(status: str = "verified") -> dict[str, Any]:
    return {
        "status": status,
        "failed_checks": [] if status != "blocked" else ["router_backends_readable"],
        "warnings": [],
        "summary": {"tool_count": 4, "backend_count": 2, "filtered_tool_count": 4},
    }


def _quality_pass(_repo_root: Path) -> list[dict[str, Any]]:
    return [
        {"name": "ruff", "command": ["uv", "run", "ruff", "check", "."], "ok": True},
        {"name": "pytest", "command": ["uv", "run", "pytest", "-q"], "ok": True},
    ]


def test_package_metadata_exposes_git_installable_console_script() -> None:
    metadata = tomllib.loads(Path("pyproject.toml").read_text(encoding="utf-8"))

    assert metadata["project"]["scripts"]["lazy-mcp-router"] == "lazy_mcp_router.cli:main"
    assert metadata["build-system"]["build-backend"] == "hatchling.build"
    assert metadata["tool"]["hatch"]["build"]["targets"]["wheel"]["packages"] == [
        "src/lazy_mcp_router"
    ]


def test_policy_pack_classifies_builtin_mcp_risk_families() -> None:
    assert classify_server("git-mcp", {"url": "https://gitmcp.io/docs"}).classification == (
        "lazy-safe"
    )
    assert classify_server("browseros", {"url": "http://127.0.0.1:3000/mcp"}).classification == (
        "browser-gui"
    )
    assert classify_server("opennews", {"env": {"OPENNEWS_TOKEN": "x"}}).classification == (
        "secret-heavy"
    )
    assert classify_server("publisher", {"command": "post-to-x"}).classification == "write-risk"


def test_l4_doctor_fast_keeps_hardened_runtime_at_l35_with_next_actions(
    tmp_path: Path,
) -> None:
    report = build_l4_doctor_report(
        repo_root=tmp_path,
        doctor_report=_doctor_report(),
        catalog_report=_catalog_report(),
        full=False,
        write=False,
        now=1234.0,
    )

    assert report["schema_version"] == L4_DOCTOR_SCHEMA_VERSION
    assert report["status"] == "warn"
    assert report["current_level"] == "L3.5"
    assert report["summary"]["current_level"] == "L3.5"
    assert "full_verification_not_run" in report["soft_blockers"]
    assert "run_doctor_full" in report["next_actions"]


def test_l4_doctor_full_promotes_to_l4_when_quality_install_and_clean_room_pass(
    tmp_path: Path,
) -> None:
    (tmp_path / "README.md").write_text(
        "Install with `uv tool install git+https://github.com/acme/lazy-mcp-router.git`.\n"
        "Run `lazy-mcp-router doctor --full` for verification.\n",
        encoding="utf-8",
    )
    state = tmp_path / "state"
    state.mkdir()
    (state / "step10.10.5-clean-room-smoke.json").write_text(
        json.dumps({"status": "verified", "failed_checks": []}),
        encoding="utf-8",
    )

    report = build_l4_doctor_report(
        repo_root=tmp_path,
        doctor_report=_doctor_report(),
        catalog_report=_catalog_report(),
        full=True,
        quality_runner=_quality_pass,
        write=False,
        now=1234.0,
    )

    assert report["status"] == "verified"
    assert report["current_level"] == "L4"
    assert report["quality"]["checks"]["ruff"]["ok"] is True
    assert report["checks"]["git_url_install_docs_present"] is True
    assert report["checks"]["clean_room_smoke_verified"] is True


def test_l4_doctor_accepts_existing_ok_clean_room_smoke_artifact(tmp_path: Path) -> None:
    (tmp_path / "README.md").write_text(
        "Install with `uv tool install git+https://github.com/acme/lazy-mcp-router.git`.\n"
        "Run `lazy-mcp-router doctor --full` for verification.\n",
        encoding="utf-8",
    )
    state = tmp_path / "state"
    state.mkdir()
    (state / "step10.10.5-clean-room-smoke.json").write_text(
        json.dumps({"status": "ok", "smoke_result": {"load_ok": True, "call_ok": True}}),
        encoding="utf-8",
    )

    report = build_l4_doctor_report(
        repo_root=tmp_path,
        doctor_report=_doctor_report(),
        catalog_report=_catalog_report(),
        full=True,
        quality_runner=_quality_pass,
        write=False,
        now=1234.0,
    )

    assert report["checks"]["clean_room_smoke_verified"] is True
    assert report["current_level"] == "L4"


def test_product_cli_commands_return_safe_envelopes_without_writing_by_default() -> None:
    calls: list[tuple[str, bool]] = []

    def doctor_builder(**kwargs: Any) -> dict[str, Any]:
        calls.append(("doctor", kwargs["write"]))
        return {"schema_version": L4_DOCTOR_SCHEMA_VERSION, "status": "warn"}

    def catalog_builder(**kwargs: Any) -> dict[str, Any]:
        calls.append(("catalog", kwargs["write"]))
        assert isinstance(kwargs["receipt_path"], Path)
        return {"schema_version": "step10.49.mcp_capability_catalog_v1.v1", "status": "verified"}

    def onboard_builder(**kwargs: Any) -> dict[str, Any]:
        calls.append(("onboard", kwargs["write"]))
        return {"schema_version": "lazy_mcp_router.profile_manager_apply.v1", "status": "warn"}

    code, doctor = run_cli(["doctor"], doctor_builder=doctor_builder)
    code_catalog, catalog = run_cli(["catalog", "--query", "git"], catalog_builder=catalog_builder)
    code_onboard, onboard = run_cli(
        ["onboard", "--codex-dir", "/tmp/codex"], onboard_builder=onboard_builder
    )

    assert code == 0
    assert doctor["schema_version"] == "step5.v1"
    assert doctor["command"] == "doctor"
    assert doctor["result"]["status"] == "warn"
    assert code_catalog == 0
    assert catalog["command"] == "catalog"
    assert code_onboard == 0
    assert onboard["command"] == "onboard"
    assert calls == [("doctor", False), ("catalog", False), ("onboard", False)]


def test_product_cli_commands_accept_pretty_after_subcommand() -> None:
    def builder(**_kwargs: Any) -> dict[str, Any]:
        return {"schema_version": L4_DOCTOR_SCHEMA_VERSION, "status": "warn"}

    code, payload = run_cli(["doctor", "--pretty"], doctor_builder=builder)

    assert code == 0
    assert payload["command"] == "doctor"


def _write_profile_fixture(root: Path) -> None:
    root.mkdir()
    (root / "config.toml").write_text(
        """
[mcp_servers.lazy-mcp-router]
command = "/repo/scripts/lazy-mcp-router-mcp"
args = ["--proxy-url", "http://127.0.0.1:7791"]
""",
        encoding="utf-8",
    )
    (root / "browser.config.toml").write_text(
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
    (root / "crypto-intel.config.toml").write_text(
        """
[mcp_servers.twitter]
command = "npx"
args = ["-y", "twitter-mcp"]
env = { TWITTER_TOKEN = "SECRET_VALUE_SHOULD_NOT_LEAK" }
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

[profiles.crypto-intel]
mode = "observed_only"
reason = "secret-heavy profile"
""",
        encoding="utf-8",
    )


def _write_manager_inputs(repo_root: Path) -> None:
    state = repo_root / "state"
    state.mkdir()
    (state / "step10.36-mcp-change-doctor.json").write_text(
        json.dumps(
            {
                "schema_version": "step10.36.mcp_change_doctor.v1",
                "status": "verified",
                "failed_checks": [],
                "warnings": [],
            }
        ),
        encoding="utf-8",
    )
    (state / "step10.49-mcp-capability-catalog-v1.json").write_text(
        json.dumps(
            {
                "schema_version": "step10.49.mcp_capability_catalog_v1.v1",
                "status": "verified",
                "failed_checks": [],
                "warnings": [],
                "summary": {"tool_count": 4, "backend_count": 2},
            }
        ),
        encoding="utf-8",
    )


def test_profile_manager_apply_only_touches_ready_managed_profiles(tmp_path: Path) -> None:
    repo_root = tmp_path / "repo"
    codex_dir = tmp_path / ".codex"
    repo_root.mkdir()
    _write_profile_fixture(codex_dir)
    _write_policy(repo_root / "profile-manager.policy.toml")
    _write_manager_inputs(repo_root)

    report = build_mcp_profile_manager_apply_report(
        repo_root=repo_root,
        codex_dir=codex_dir,
        policy_path=repo_root / "profile-manager.policy.toml",
        output_path=repo_root / "state" / "apply.json",
        confirm_apply=True,
        now=1234.0,
    )

    browser_text = (codex_dir / "browser.config.toml").read_text(encoding="utf-8")
    crypto_text = (codex_dir / "crypto-intel.config.toml").read_text(encoding="utf-8")

    assert report["status"] == "verified"
    assert report["schema_version"] == "lazy_mcp_router.profile_manager_apply.v1"
    assert report["applied_profiles"] == ["browser"]
    assert report["postflight"]["summary"]["drift_count"] == 0
    assert "git-mcp" not in browser_text
    assert "lazy-mcp-router" in browser_text
    assert "SECRET_VALUE_SHOULD_NOT_LEAK" in crypto_text
    assert report["backups"][0]["profile"] == "browser"
    assert Path(report["backups"][0]["backup_path"]).exists()
