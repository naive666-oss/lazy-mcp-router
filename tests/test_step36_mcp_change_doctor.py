from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from lazy_mcp_router.mcp_change_doctor import (
    MCP_CHANGE_DOCTOR_SCHEMA_VERSION,
    build_mcp_change_doctor_report,
    main,
)


def _write_codex_config(
    codex_dir: Path,
    *,
    default_servers: list[str] | None = None,
    extra_profiles: dict[str, list[str]] | None = None,
) -> None:
    codex_dir.mkdir()
    servers = default_servers or ["lazy-mcp-router"]
    (codex_dir / "config.toml").write_text(_toml_for_servers(servers), encoding="utf-8")
    for profile, profile_servers in (extra_profiles or {}).items():
        (codex_dir / f"{profile}.config.toml").write_text(
            _toml_for_servers(profile_servers),
            encoding="utf-8",
        )


def _toml_for_servers(servers: list[str]) -> str:
    rows: list[str] = []
    for server in servers:
        rows.append(f"[mcp_servers.{server}]")
        if server == "browseros":
            rows.append('url = "http://172.20.144.1:9200/mcp"')
        elif server == "git-mcp":
            rows.append('url = "https://gitmcp.io/docs"')
        elif server == "lazy-mcp-router":
            rows.extend(
                [
                    'command = "/home/crazy/lazy-mcp-router/scripts/lazy-mcp-router-mcp"',
                    "args = []",
                ]
            )
        else:
            rows.extend(['command = "npx"', f'args = ["-y", "{server}"]'])
        rows.extend(
            [
                "",
                f"[mcp_servers.{server}.env]",
                'API_TOKEN = "SECRET_VALUE_SHOULD_NOT_LEAK"',
                "",
            ]
        )
    return "\n".join(rows)


def _write_router_config(repo_root: Path, body: str = "") -> None:
    (repo_root / "router.config.toml").write_text(
        "[router]\n"
        'adapter_allowlist = ["direct_stdio", "mcp_remote"]\n'
        'allowed_remote_hosts = ["gitmcp.io"]\n\n' + body,
        encoding="utf-8",
    )


def _write_fresh_artifacts(repo_root: Path) -> None:
    state = repo_root / "state"
    state.mkdir(exist_ok=True)
    for name in ("step10.31-refresh-latest.json", "step10.33-stability-seal.json"):
        (state / name).write_text(
            json.dumps({"status": "verified", "generated_at": "2026-06-14T00:00:00Z"}),
            encoding="utf-8",
        )


def _write_shadow_refresh_warning_artifact(repo_root: Path) -> None:
    state = repo_root / "state"
    state.mkdir(exist_ok=True)
    (state / "step10.31-refresh-latest.json").write_text(
        json.dumps(
            {
                "status": "blocked",
                "failed_checks": ["step10_29_verified"],
                "freeze_gate": {
                    "failed_checks": ["shadow_refresh_ok"],
                    "shadow_profile": {"status": "ready", "freshness_status": "fresh"},
                },
            }
        ),
        encoding="utf-8",
    )
    (state / "step10.33-stability-seal.json").write_text(
        json.dumps({"status": "verified"}),
        encoding="utf-8",
    )


def _fetcher_factory(
    *,
    router_status: str = "ok",
    router_backends: list[dict[str, Any]] | None = None,
    pj_status: str = "ok",
    receipt_log_enabled: bool = True,
):
    backends = router_backends or [
        {"backend_id": "synthetic::canary", "state": "COLD", "trust_tier": "T5_RUNTIME_APPROVED"}
    ]

    def fetch(url: str) -> dict[str, Any]:
        if url.endswith("/healthz"):
            return {"ok": router_status == "ok"}
        if url.endswith("/status"):
            return {
                "router_status": router_status,
                "receipt_log_enabled": receipt_log_enabled,
                "receipt_count": 5,
            }
        if url.endswith("/backends"):
            return {"items": backends}
        if url.endswith("/capabilities"):
            return {"items": []}
        if url.endswith("/api/codex/mcp-lazy/v2"):
            return {
                "status": pj_status,
                "default_enabled_count": 1,
                "default_budget_status": "ideal",
            }
        raise AssertionError(url)

    return fetch


def _build_report(
    tmp_path: Path,
    *,
    default_servers: list[str] | None = None,
    router_config: str = "",
    fetch_json=None,
    write: bool = True,
) -> dict[str, Any]:
    repo_root = tmp_path / "repo"
    codex_dir = tmp_path / ".codex"
    repo_root.mkdir()
    _write_codex_config(codex_dir, default_servers=default_servers)
    _write_router_config(repo_root, router_config)
    _write_fresh_artifacts(repo_root)
    return build_mcp_change_doctor_report(
        repo_root=repo_root,
        codex_dir=codex_dir,
        router_base_url="http://router.test",
        pj_url="http://pj.test/api/codex/mcp-lazy/v2",
        output_path=repo_root / "state" / "step10.36-mcp-change-doctor.json",
        write=write,
        fetch_json=fetch_json or _fetcher_factory(),
    )


def test_doctor_verifies_clean_default_surface_without_secret_values(tmp_path: Path) -> None:
    report = _build_report(tmp_path)

    assert report["schema_version"] == MCP_CHANGE_DOCTOR_SCHEMA_VERSION
    assert report["status"] == "verified"
    assert report["failed_checks"] == []
    assert report["default_mcp_servers"] == ["lazy-mcp-router"]
    assert report["next_recommendation"] == "freeze"

    artifact = Path(report["output_path"])
    rendered = artifact.read_text(encoding="utf-8")
    assert "SECRET_VALUE_SHOULD_NOT_LEAK" not in rendered
    assert "API_TOKEN" in rendered


def test_doctor_blocks_when_default_profile_is_over_budget(tmp_path: Path) -> None:
    report = _build_report(tmp_path, default_servers=["browseros", "git-mcp", "lazy-mcp-router"])

    assert report["status"] == "blocked"
    assert "default_exact_surface" in report["failed_checks"]
    assert report["next_recommendation"] == "stop"
    assert any(item["code"] == "default_surface_drift" for item in report["sop_findings"])


def test_doctor_blocks_browser_gui_backend_in_router_runtime(tmp_path: Path) -> None:
    report = _build_report(
        tmp_path,
        router_config="""
[router.backends."default::browseros"]
enabled = true
runtime_enabled = true
runtime_fingerprint = "sha256:browseros"
allowed_tools = ["click"]
tool_risks = { click = "read" }
allow_unknown_tools = false
allow_write_tools = false
""",
    )

    assert report["status"] == "blocked"
    assert "no_browser_gui_runtime_backends" in report["failed_checks"]
    assert any(item["backend_id"] == "default::browseros" for item in report["sop_findings"])


def test_doctor_blocks_unknown_and_write_runtime_backends(tmp_path: Path) -> None:
    report = _build_report(
        tmp_path,
        router_config="""
[router.backends."repo-ops::danger"]
enabled = true
runtime_enabled = true
runtime_fingerprint = "sha256:danger"
allowed_tools = ["delete_file"]
tool_risks = { delete_file = "write" }
allow_unknown_tools = true
allow_write_tools = true
""",
    )

    assert report["status"] == "blocked"
    assert "no_unknown_runtime_backends" in report["failed_checks"]
    assert "no_write_runtime_backends" in report["failed_checks"]


@pytest.mark.parametrize(
    ("fetch_json", "failed_check"),
    [
        (_fetcher_factory(router_status="blocked"), "router_status_ok"),
        (_fetcher_factory(pj_status="blocked"), "pj_monitor_ok"),
        (
            _fetcher_factory(
                router_backends=[
                    {
                        "backend_id": "repo-ops::git-mcp",
                        "state": "FAILED",
                        "trust_tier": "T5_RUNTIME_APPROVED",
                    }
                ]
            ),
            "router_no_failed_or_blocked",
        ),
    ],
)
def test_doctor_blocks_unhealthy_router_pj_or_backend(
    tmp_path: Path,
    fetch_json,
    failed_check: str,
) -> None:
    report = _build_report(tmp_path, fetch_json=fetch_json)

    assert report["status"] == "blocked"
    assert failed_check in report["failed_checks"]


def test_doctor_warns_when_evidence_artifacts_are_missing(tmp_path: Path) -> None:
    repo_root = tmp_path / "repo"
    codex_dir = tmp_path / ".codex"
    repo_root.mkdir()
    _write_codex_config(codex_dir)
    _write_router_config(repo_root)

    report = build_mcp_change_doctor_report(
        repo_root=repo_root,
        codex_dir=codex_dir,
        router_base_url="http://router.test",
        pj_url="http://pj.test/api/codex/mcp-lazy/v2",
        output_path=repo_root / "state" / "step10.36-mcp-change-doctor.json",
        write=True,
        fetch_json=_fetcher_factory(),
    )

    assert report["status"] == "warn"
    assert report["failed_checks"] == []
    assert "refresh_artifact_present" in report["warnings"]
    assert "stability_seal_present" in report["warnings"]
    assert report["next_recommendation"] == "refresh"


def test_doctor_does_not_loop_refresh_for_nonblocking_shadow_refresh_warning(
    tmp_path: Path,
) -> None:
    repo_root = tmp_path / "repo"
    codex_dir = tmp_path / ".codex"
    repo_root.mkdir()
    _write_codex_config(codex_dir)
    _write_router_config(repo_root)
    _write_shadow_refresh_warning_artifact(repo_root)

    report = build_mcp_change_doctor_report(
        repo_root=repo_root,
        codex_dir=codex_dir,
        router_base_url="http://router.test",
        pj_url="http://pj.test/api/codex/mcp-lazy/v2",
        output_path=repo_root / "state" / "step10.36-mcp-change-doctor.json",
        write=True,
        fetch_json=_fetcher_factory(),
    )

    assert report["status"] == "warn"
    assert report["failed_checks"] == []
    assert "refresh_shadow_refresh_warning" in report["warnings"]
    assert "refresh_artifact_verified" not in report["warnings"]
    assert report["next_recommendation"] == "freeze"


def test_doctor_dry_run_does_not_write_artifact(tmp_path: Path) -> None:
    report = _build_report(tmp_path, write=False)

    assert report["status"] == "verified"
    assert not Path(report["output_path"]).exists()


def test_doctor_cli_returns_zero_for_warn_and_prints_pretty_json(tmp_path: Path, capsys) -> None:
    repo_root = tmp_path / "repo"
    codex_dir = tmp_path / ".codex"
    repo_root.mkdir()
    _write_codex_config(codex_dir)
    _write_router_config(repo_root)

    code = main(
        [
            "--repo-root",
            str(repo_root),
            "--codex-dir",
            str(codex_dir),
            "--router-url",
            "http://router.test",
            "--pj-url",
            "http://pj.test/api/codex/mcp-lazy/v2",
            "--pretty",
        ],
        fetch_json=_fetcher_factory(),
    )

    captured = capsys.readouterr()
    assert code == 0
    assert '\n  "checks"' in captured.out
    assert "SECRET_VALUE_SHOULD_NOT_LEAK" not in captured.out
    assert (repo_root / "state" / "step10.36-mcp-change-doctor.json").exists()
