from __future__ import annotations

import json
from pathlib import Path

from lazy_mcp_router.final_stability import (
    _artifact_secret_scan_clean,
    _router_runtime_cwd_clean,
)


def test_artifact_secret_scan_allows_env_key_names_without_values(tmp_path: Path) -> None:
    state = tmp_path / "state"
    state.mkdir()
    (state / "step10.36-mcp-change-doctor.json").write_text(
        json.dumps({"env_allowlist": ["XACTIONS_SESSION_COOKIE", "OPENAI_API_KEY"]}),
        encoding="utf-8",
    )

    assert _artifact_secret_scan_clean(state) is True


def test_artifact_secret_scan_blocks_secret_like_values(tmp_path: Path) -> None:
    state = tmp_path / "state"
    state.mkdir()
    (state / "step10.33-stability-seal.json").write_text(
        json.dumps({"value": "sk-test-redacted-placeholder"}),
        encoding="utf-8",
    )

    assert _artifact_secret_scan_clean(state) is False


def test_router_runtime_cwd_clean_uses_pm2_row_when_visible(tmp_path: Path) -> None:
    snapshot = {
        "pm2": {
            "items": [
                {
                    "name": "lazy-mcp-router-http",
                    "cwd": str(tmp_path),
                }
            ]
        }
    }

    assert _router_runtime_cwd_clean(snapshot, tmp_path) is True


def test_router_runtime_cwd_clean_accepts_verified_listener_fallback(tmp_path: Path) -> None:
    snapshot = {
        "pm2": {"items": []},
        "listener_processes": {
            "7791": {
                "cwd": str(tmp_path),
                "argv": ["/python", str(tmp_path / "scripts" / "lazy-mcp-router-http")],
            }
        },
    }

    assert _router_runtime_cwd_clean(snapshot, tmp_path) is True


def test_router_runtime_cwd_clean_rejects_wrong_listener_cwd(tmp_path: Path) -> None:
    snapshot = {
        "pm2": {"items": []},
        "listener_processes": {
            "7791": {
                "cwd": str(tmp_path / "other"),
                "argv": ["/python", str(tmp_path / "scripts" / "lazy-mcp-router-http")],
            }
        },
    }

    assert _router_runtime_cwd_clean(snapshot, tmp_path) is False
