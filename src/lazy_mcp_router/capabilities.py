from __future__ import annotations

import shutil
from collections.abc import Iterable, Mapping
from enum import StrEnum
from pathlib import PurePath
from typing import Any
from urllib.parse import urlparse

from lazy_mcp_router.backend_compiler import (
    capability_receipts_from_evaluations,
    evaluate_backends,
)
from lazy_mcp_router.codex_config import DiscoveredBackend
from lazy_mcp_router.models import BackendRuntime
from lazy_mcp_router.redaction import redact_text
from lazy_mcp_router.router_config import RouterBackendSettings, RouterSettings


class TrustTier(StrEnum):
    T0_BLOCKED = "T0_BLOCKED"
    T1_OBSERVED = "T1_OBSERVED"
    T2_LOCAL_CANDIDATE = "T2_LOCAL_CANDIDATE"
    T3_TRUSTED_REMOTE_CANDIDATE = "T3_TRUSTED_REMOTE_CANDIDATE"
    T4_CONFIGURED_BACKEND = "T4_CONFIGURED_BACKEND"
    T5_RUNTIME_APPROVED = "T5_RUNTIME_APPROVED"


class ActivationLevel(StrEnum):
    DISCOVERED = "discovered"
    ELIGIBLE = "eligible"
    CONFIGURED = "configured"


class ProofResult(StrEnum):
    PASS = "pass"
    FAIL = "fail"
    SKIP = "skip"


DIRECT_STDIO = "direct_stdio"
MCP_REMOTE = "mcp_remote"


def is_npx_available() -> bool:
    return shutil.which("npx") is not None


def build_capabilities(
    backends: Iterable[DiscoveredBackend],
    settings: RouterSettings,
    runtimes: Mapping[str, BackendRuntime] | None = None,
    *,
    npx_available: bool | None = None,
) -> list[dict[str, Any]]:
    npx_ok = is_npx_available() if npx_available is None else npx_available
    evaluations = evaluate_backends(backends, settings, npx_available=npx_ok)
    return capability_receipts_from_evaluations(evaluations, runtimes)


def _capability_receipt(
    backend: DiscoveredBackend,
    settings: RouterSettings,
    runtime: BackendRuntime | None,
    npx_available: bool,
) -> dict[str, Any]:
    command_name = _command_name(backend.command)
    parsed_url = urlparse(backend.url or "")
    url_scheme = parsed_url.scheme.lower() or None
    url_host = _normalize_host(parsed_url.hostname)
    adapter = _adapter_for_backend(command_name, backend.url)
    transport = _transport_name(adapter, url_scheme)
    router_backend = settings.backends.get(backend.backend_id)

    diagnostics: list[str] = []
    reasons: list[str] = []
    eligibility_proof: list[dict[str, str]] = []
    configuration_proof: list[dict[str, str]] = []
    runtime_proof: list[dict[str, str]] = []

    tier = TrustTier.T1_OBSERVED
    activation_level = ActivationLevel.DISCOVERED

    _check(
        eligibility_proof,
        "codex_enabled",
        backend.enabled_in_codex,
        "Codex profile row is enabled",
        "enabled=true" if backend.enabled_in_codex else "enabled=false",
    )
    if not backend.enabled_in_codex:
        tier = TrustTier.T0_BLOCKED
        diagnostics.append("disabled_in_codex")
        reasons.append("disabled_in_codex")
    elif adapter is None:
        tier = TrustTier.T0_BLOCKED
        diagnostics.append("missing_command_or_url")
        reasons.append("missing_command_or_url")
        _check(
            eligibility_proof,
            "transport_present",
            False,
            "Backend must define command or URL",
            "missing",
        )
    elif adapter == DIRECT_STDIO:
        tier, activation_level = _classify_direct_stdio(
            settings,
            diagnostics,
            reasons,
            eligibility_proof,
        )
    else:
        tier, activation_level = _classify_mcp_remote(
            settings,
            url_scheme,
            url_host,
            npx_available,
            diagnostics,
            reasons,
            eligibility_proof,
        )

    env_contract = _env_contract(backend, router_backend)
    if activation_level == ActivationLevel.ELIGIBLE:
        tier, activation_level = _promote_router_configured(
            router_backend,
            env_contract,
            tier,
            activation_level,
            diagnostics,
            reasons,
            configuration_proof,
        )
    else:
        _check(
            configuration_proof,
            "eligible_before_configuration",
            False,
            "Only eligible backends can be configured",
            "not eligible",
            skipped=True,
        )

    runtime_overlay = _runtime_overlay(runtime)
    _check(
        runtime_proof,
        "runtime_approval",
        False,
        "Runtime approval requires an explicit future control-plane grant",
        runtime_overlay["state"],
        skipped=True,
    )

    eligible = activation_level in {ActivationLevel.ELIGIBLE, ActivationLevel.CONFIGURED}
    configured = activation_level == ActivationLevel.CONFIGURED
    receipt = {
        "backend_id": backend.backend_id,
        "profile": backend.profile,
        "server": backend.server,
        "trust_tier": tier.value,
        "activation_level": activation_level.value,
        "source_provenance": {
            "source_type": backend.source_type,
            "source_file": PurePath(backend.source_file).name,
            "config_hash": backend.config_hash,
            "config_stale": False,
            "enabled_in_codex": backend.enabled_in_codex,
            "auto_path_count": len(backend.auto_paths),
        },
        "transport_summary": {
            "transport": transport,
            "adapter": adapter or "unsupported",
            "command_name": command_name,
            "args_count": max(0, len(backend.command) - 1),
            "url_scheme": url_scheme,
            "url_host": url_host,
        },
        "env_contract": env_contract,
        "activation_gate": {
            "eligible": eligible,
            "configured": configured,
            "start_allowed": False,
            "call_allowed": False,
            "reasons": reasons,
        },
        "runtime_overlay": runtime_overlay,
        "proof": {
            "eligibility": eligibility_proof,
            "configuration": configuration_proof,
            "runtime": runtime_proof,
        },
        "diagnostics": diagnostics,
        # Stable convenience fields for dashboards that need compact columns.
        "adapter": adapter,
        "command_name": command_name,
        "args_count": max(0, len(backend.command) - 1),
        "url_scheme": url_scheme,
        "url_host": url_host,
        "env_keys": env_contract["env_keys"],
        "auto_path_count": len(backend.auto_paths),
        "router_config_present": router_backend is not None,
        "enabled_in_router_config": bool(router_backend.enabled) if router_backend else False,
        "allowed_tools_count": len(router_backend.allowed_tools) if router_backend else 0,
    }
    return receipt


def _classify_direct_stdio(
    settings: RouterSettings,
    diagnostics: list[str],
    reasons: list[str],
    proof: list[dict[str, str]],
) -> tuple[TrustTier, ActivationLevel]:
    allowed = DIRECT_STDIO in _normalized_set(settings.adapter_allowlist)
    _check(
        proof,
        "direct_stdio_adapter_allowed",
        allowed,
        "direct_stdio must be in router.adapter_allowlist",
        DIRECT_STDIO,
    )
    if not allowed:
        diagnostics.append("adapter_not_allowlisted:direct_stdio")
        reasons.append("adapter_not_allowlisted")
        return TrustTier.T1_OBSERVED, ActivationLevel.DISCOVERED
    return TrustTier.T2_LOCAL_CANDIDATE, ActivationLevel.ELIGIBLE


def _classify_mcp_remote(
    settings: RouterSettings,
    url_scheme: str | None,
    url_host: str | None,
    npx_available: bool,
    diagnostics: list[str],
    reasons: list[str],
    proof: list[dict[str, str]],
) -> tuple[TrustTier, ActivationLevel]:
    if url_scheme == "http" and not settings.allow_insecure_http:
        diagnostics.append("insecure_http_blocked")
        reasons.append("insecure_http_blocked")
        _check(
            proof,
            "https_transport_required",
            False,
            "HTTP remote MCP is blocked unless allow_insecure_http=true",
            "http",
        )
        return TrustTier.T0_BLOCKED, ActivationLevel.DISCOVERED

    remote_allowed = MCP_REMOTE in _normalized_set(settings.adapter_allowlist)
    supported_scheme = url_scheme in {"http", "https"}
    host_allowed = bool(url_host and url_host in _normalized_set(settings.allowed_remote_hosts))
    bridge_available = npx_available

    checks = {
        "mcp_remote_adapter_allowed": remote_allowed,
        "remote_url_scheme_supported": supported_scheme,
        "remote_host_allowed": host_allowed,
        "mcp_remote_bridge_available": bridge_available,
    }
    _check(proof, "mcp_remote_adapter_allowed", remote_allowed, "mcp_remote allowlist", MCP_REMOTE)
    _check(
        proof,
        "remote_url_scheme_supported",
        supported_scheme,
        "Remote MCP URL must be http or https",
        url_scheme or "missing",
    )
    _check(
        proof,
        "remote_host_allowed",
        host_allowed,
        "Remote host must be in allowed_remote_hosts",
        url_host or "missing",
    )
    _check(proof, "mcp_remote_bridge_available", bridge_available, "npx is available", "npx")

    if not remote_allowed:
        diagnostics.append("adapter_not_allowlisted:mcp_remote")
        reasons.append("adapter_not_allowlisted")
    if not supported_scheme:
        diagnostics.append("unsupported_url_scheme")
        reasons.append("unsupported_url_scheme")
    elif url_scheme == "http":
        diagnostics.append("insecure_http_allowed")
    if not url_host:
        diagnostics.append("missing_url_host")
        reasons.append("missing_url_host")
    elif not host_allowed:
        diagnostics.append("remote_host_not_allowlisted")
        reasons.append("remote_host_not_allowlisted")
    if not bridge_available:
        diagnostics.append("npx_missing")
        reasons.append("npx_missing")

    blocking_checks = {key for key, value in checks.items() if not value}
    if blocking_checks:
        return TrustTier.T1_OBSERVED, ActivationLevel.DISCOVERED
    return TrustTier.T3_TRUSTED_REMOTE_CANDIDATE, ActivationLevel.ELIGIBLE


def _promote_router_configured(
    router_backend: RouterBackendSettings | None,
    env_contract: dict[str, Any],
    tier: TrustTier,
    activation_level: ActivationLevel,
    diagnostics: list[str],
    reasons: list[str],
    proof: list[dict[str, str]],
) -> tuple[TrustTier, ActivationLevel]:
    config_present = router_backend is not None
    _check(
        proof,
        "router_backend_present",
        config_present,
        "Backend must be present in router.backends",
        "present" if config_present else "missing",
    )
    if router_backend is None:
        diagnostics.append("router_backend_missing")
        reasons.append("requires_router_allowlist")
        return tier, activation_level

    _check(
        proof,
        "router_backend_enabled",
        router_backend.enabled,
        "Backend row must set enabled=true",
        "enabled=true" if router_backend.enabled else "enabled=false",
    )
    if not router_backend.enabled:
        diagnostics.append("router_backend_disabled")
        reasons.append("router_backend_disabled")
        return tier, activation_level

    has_tools = bool(router_backend.allowed_tools)
    _check(
        proof,
        "tool_allowlist_present",
        has_tools,
        "Configured backend must name allowed_tools",
        f"count={len(router_backend.allowed_tools)}",
    )
    if not has_tools:
        diagnostics.append("router_allowed_tools_missing")
        reasons.append("missing_tool_allowlist")
        return tier, activation_level

    env_ready = not env_contract["missing_env_keys"]
    _check(
        proof,
        "required_env_available",
        env_ready,
        "required_env keys must be visible in Codex MCP config",
        f"missing_count={len(env_contract['missing_env_keys'])}",
    )
    if not env_ready:
        diagnostics.append("required_env_missing")
        reasons.append("required_env_missing")
        return tier, activation_level

    return TrustTier.T4_CONFIGURED_BACKEND, ActivationLevel.CONFIGURED


def _env_contract(
    backend: DiscoveredBackend,
    router_backend: RouterBackendSettings | None,
) -> dict[str, Any]:
    env_keys = sorted({str(key) for key in backend.env_keys})
    required_env = sorted(router_backend.required_env) if router_backend else []
    env_allowlist = sorted(router_backend.env_allowlist) if router_backend else []
    return {
        "env_keys": env_keys,
        "required_env": required_env,
        "missing_env_keys": sorted(set(required_env) - set(env_keys)),
        "injectable_env_keys": sorted(set(env_allowlist) & set(env_keys)),
    }


def _runtime_overlay(runtime: BackendRuntime | None) -> dict[str, Any]:
    if runtime is None:
        return {
            "state": "COLD",
            "startup_ms": None,
            "call_count": 0,
            "last_used_at": None,
            "failure_reason": None,
        }
    return {
        "state": runtime.state.value,
        "startup_ms": runtime.startup_ms,
        "call_count": runtime.call_count,
        "last_used_at": runtime.last_used_at,
        "failure_reason": redact_text(runtime.failure_reason)[:240]
        if runtime.failure_reason
        else None,
    }


def _check(
    rows: list[dict[str, str]],
    check: str,
    passed: bool,
    rule: str,
    evidence: str,
    *,
    skipped: bool = False,
) -> None:
    result = ProofResult.SKIP if skipped else ProofResult.PASS if passed else ProofResult.FAIL
    rows.append(
        {
            "check": check,
            "result": result.value,
            "rule": rule,
            "evidence": evidence,
        }
    )


def _transport_name(adapter: str | None, url_scheme: str | None) -> str:
    if adapter == DIRECT_STDIO:
        return "stdio"
    if adapter == MCP_REMOTE and url_scheme in {"http", "https"}:
        return url_scheme
    return "unknown"


def _adapter_for_backend(command_name: str | None, url: str | None) -> str | None:
    if url:
        return MCP_REMOTE
    if command_name:
        return DIRECT_STDIO
    return None


def _command_name(command: list[str]) -> str | None:
    if not command:
        return None
    value = str(command[0]).replace("\\", "/").strip()
    if not value:
        return None
    return value.rsplit("/", 1)[-1]


def _normalize_host(host: str | None) -> str | None:
    if not host:
        return None
    return host.rstrip(".").lower()


def _normalized_set(values: set[str]) -> set[str]:
    return {str(value).lower() for value in values}
