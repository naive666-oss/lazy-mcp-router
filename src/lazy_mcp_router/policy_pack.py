from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from lazy_mcp_router.redaction import redact_text

BROWSER_MARKERS = ("browser", "browseros", "playwright", "chrome", "gui", "session", "devtools")
SECRET_MARKERS = ("token", "secret", "credential", "password", "api_key", "apikey", "oauth")
WRITE_MARKERS = (
    "write",
    "delete",
    "remove",
    "save",
    "publish",
    "post",
    "trade",
    "swap",
    "send",
    "mutation",
)
LAZY_SAFE_MARKERS = ("fetch", "search", "docs", "read", "list", "git-mcp")


@dataclass(frozen=True)
class PolicyClassification:
    server: str
    classification: str
    recommendation: str
    risk_tier: str
    approval_required: bool
    required_smoke: list[str]
    reason: str


def classify_server(server: str, config: dict[str, Any]) -> PolicyClassification:
    text = _candidate_haystack(server, config)
    env_keys = _env_keys(config)
    if _contains_any(text, BROWSER_MARKERS):
        return _classification(
            server,
            "browser-gui",
            "browser/gui/session marker detected; keep direct in a dedicated profile",
        )
    if _contains_any(" ".join(env_keys).lower(), SECRET_MARKERS):
        return _classification(
            server,
            "secret-heavy",
            "secret-like env key detected; do not runtime approve automatically",
        )
    if _contains_any(text, WRITE_MARKERS):
        return _classification(
            server,
            "write-risk",
            "write/mutation marker detected; require manual approval",
        )
    if not env_keys and _contains_any(text, LAZY_SAFE_MARKERS):
        return _classification(
            server,
            "lazy-safe",
            "read-only candidate with no browser/session/write/secret markers",
        )
    return _classification(server, "unknown", "risk is unknown; manual review required")


def _classification(server: str, classification: str, reason: str) -> PolicyClassification:
    return PolicyClassification(
        server=server,
        classification=classification,
        recommendation=_recommendation(classification),
        risk_tier=_risk_tier(classification),
        approval_required=classification in {"secret-heavy", "write-risk", "unknown"},
        required_smoke=_required_smoke(classification),
        reason=reason,
    )


def _recommendation(classification: str) -> str:
    return {
        "lazy-safe": "router_candidate",
        "browser-gui": "dedicated_profile_direct",
        "secret-heavy": "disabled_observed",
        "write-risk": "manual_review",
        "unknown": "manual_review",
    }[classification]


def _risk_tier(classification: str) -> str:
    return {
        "lazy-safe": "T3_CANDIDATE",
        "browser-gui": "T4_DEDICATED_DIRECT",
        "secret-heavy": "T4_MANUAL_APPROVAL",
        "write-risk": "T4_MANUAL_APPROVAL",
        "unknown": "T2_UNKNOWN",
    }[classification]


def _required_smoke(classification: str) -> list[str]:
    if classification == "lazy-safe":
        return ["catalog_refresh", "read_only_tool_list", "mcp_change_doctor"]
    if classification == "browser-gui":
        return ["dedicated_profile_start", "session_health_probe"]
    if classification in {"secret-heavy", "write-risk"}:
        return ["manual_approval", "read_only_canary", "secret_scan"]
    return ["manual_review", "read_only_canary"]


def _candidate_haystack(server: str, config: dict[str, Any]) -> str:
    parts = [server]
    for key in ("command", "url"):
        if config.get(key):
            parts.append(str(config[key]))
    args = config.get("args")
    if isinstance(args, list):
        parts.extend(str(item) for item in args)
    return redact_text(" ".join(parts)).lower()


def _env_keys(config: dict[str, Any]) -> list[str]:
    env = config.get("env")
    if not isinstance(env, dict):
        return []
    return sorted(str(key) for key in env)


def _contains_any(text: str, markers: tuple[str, ...]) -> bool:
    return any(marker in text for marker in markers)
