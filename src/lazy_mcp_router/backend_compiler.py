from __future__ import annotations

import hashlib
import json
import re
import shutil
from collections.abc import Iterable, Mapping
from pathlib import PurePath
from typing import Any
from urllib.parse import urlparse, urlunparse

from lazy_mcp_router.codex_config import DiscoveredBackend
from lazy_mcp_router.models import BackendConfig, BackendProtocol, BackendRuntime
from lazy_mcp_router.redaction import redact_text
from lazy_mcp_router.router_config import RouterBackendSettings, RouterSettings

DIRECT_STDIO = "direct_stdio"
MCP_REMOTE = "mcp_remote"
OBSERVABILITY_SCHEMA_VERSION = "step4.v1"

T0_BLOCKED = "T0_BLOCKED"
T1_OBSERVED = "T1_OBSERVED"
T2_LOCAL_CANDIDATE = "T2_LOCAL_CANDIDATE"
T3_TRUSTED_REMOTE_CANDIDATE = "T3_TRUSTED_REMOTE_CANDIDATE"
T4_CONFIGURED_BACKEND = "T4_CONFIGURED_BACKEND"
T5_RUNTIME_APPROVED = "T5_RUNTIME_APPROVED"

DISCOVERED = "discovered"
ELIGIBLE = "eligible"
CONFIGURED = "configured"
RUNTIME_APPROVED = "runtime_approved"


class EnvResolver:
    def available_keys(self) -> set[str]:
        return set()

    def resolve_required(self, keys: set[str], allowlist: set[str]) -> dict[str, str]:
        return {}


class MappingEnvResolver(EnvResolver):
    def __init__(self, values: Mapping[str, str]) -> None:
        self._values = {str(key): str(value) for key, value in values.items()}

    def __repr__(self) -> str:
        return f"MappingEnvResolver(keys={sorted(self._values)})"

    def available_keys(self) -> set[str]:
        return set(self._values)

    def resolve_required(self, keys: set[str], allowlist: set[str]) -> dict[str, str]:
        allowed = keys & allowlist
        return {key: self._values[key] for key in sorted(allowed) if key in self._values}


class BackendEvaluation:
    __slots__ = (
        "activation_level",
        "adapter",
        "allowed_tools_count",
        "auto_path_count",
        "backend_id",
        "command_name",
        "config_hash",
        "configured",
        "diagnostics",
        "eligible",
        "enabled_in_codex",
        "enabled_in_router_config",
        "env_contract",
        "profile",
        "proof",
        "reasons",
        "router_backend",
        "router_config_present",
        "runtime_contract",
        "server",
        "source_file",
        "source_type",
        "transport",
        "transport_summary",
        "trust_tier",
        "_canonical_url",
        "_command",
        "_url",
    )

    def __init__(
        self,
        *,
        backend: DiscoveredBackend,
        router_backend: RouterBackendSettings | None,
        adapter: str | None,
        transport: str,
        transport_summary: dict[str, Any],
        env_contract: dict[str, Any],
        runtime_contract: dict[str, Any],
        proof: dict[str, list[dict[str, str]]],
        diagnostics: list[str],
        reasons: list[str],
        trust_tier: str,
        activation_level: str,
        canonical_url: str | None,
    ) -> None:
        self.backend_id = backend.backend_id
        self.profile = backend.profile
        self.server = backend.server
        self.source_type = backend.source_type
        self.source_file = PurePath(backend.source_file).name
        self.config_hash = backend.config_hash
        self.enabled_in_codex = backend.enabled_in_codex
        self.auto_path_count = len(backend.auto_paths)
        self.router_backend = router_backend
        self.router_config_present = router_backend is not None
        self.enabled_in_router_config = bool(router_backend.enabled) if router_backend else False
        self.allowed_tools_count = len(router_backend.allowed_tools) if router_backend else 0
        self.adapter = adapter
        self.transport = transport
        self.transport_summary = transport_summary
        self.command_name = transport_summary["command_name"]
        self.env_contract = env_contract
        self.runtime_contract = runtime_contract
        self.proof = proof
        self.diagnostics = diagnostics
        self.reasons = reasons
        self.trust_tier = trust_tier
        self.activation_level = activation_level
        self.eligible = activation_level in {ELIGIBLE, CONFIGURED, RUNTIME_APPROVED}
        self.configured = activation_level in {CONFIGURED, RUNTIME_APPROVED}
        self._command = list(backend.command)
        self._url = backend.url
        self._canonical_url = canonical_url

    def __repr__(self) -> str:
        return (
            "BackendEvaluation("
            f"backend_id={self.backend_id!r}, "
            f"trust_tier={self.trust_tier!r}, "
            f"activation_level={self.activation_level!r}, "
            f"adapter={self.adapter!r}, "
            f"command_name={self.command_name!r}, "
            f"url_host={self.transport_summary['url_host']!r})"
        )


def is_npx_available() -> bool:
    return shutil.which("npx") is not None


def evaluate_backends(
    backends: Iterable[DiscoveredBackend],
    settings: RouterSettings,
    *,
    env_resolver: EnvResolver | None = None,
    npx_available: bool | None = None,
) -> list[BackendEvaluation]:
    npx_ok = is_npx_available() if npx_available is None else npx_available
    resolver = env_resolver or EnvResolver()
    return [_evaluate_backend(backend, settings, resolver, npx_ok) for backend in backends]


def runtime_fingerprint_for(
    backend: DiscoveredBackend,
    settings: RouterSettings,
    *,
    env_resolver: EnvResolver | None = None,
    npx_available: bool | None = None,
) -> str:
    evaluation = _evaluate_backend(
        backend,
        settings,
        env_resolver or EnvResolver(),
        is_npx_available() if npx_available is None else npx_available,
        ignore_runtime_fingerprint=True,
    )
    return str(evaluation.runtime_contract["expected_runtime_fingerprint"])


def compile_backend_configs(
    evaluations: Iterable[BackendEvaluation],
    *,
    env_resolver: EnvResolver | None = None,
) -> list[BackendConfig]:
    resolver = env_resolver or EnvResolver()
    configs = []
    for evaluation in evaluations:
        if evaluation.trust_tier != T5_RUNTIME_APPROVED:
            continue
        router_backend = evaluation.router_backend
        if router_backend is None:
            continue
        if evaluation.adapter == MCP_REMOTE:
            command = ["npx", "-y", "mcp-remote", str(evaluation._canonical_url)]
        else:
            command = list(evaluation._command)

        required_env = set(router_backend.required_env)
        env = resolver.resolve_required(required_env, set(router_backend.env_allowlist))
        configs.append(
            BackendConfig(
                profile=evaluation.profile,
                server=evaluation.server,
                protocol=BackendProtocol.MCP_STDIO,
                command=command,
                allowed_tools=set(router_backend.allowed_tools),
                allow_unknown_tools=router_backend.allow_unknown_tools,
                allow_write_tools=router_backend.allow_write_tools,
                env=env,
                env_allowlist=set(env),
                required_env=required_env,
                declared_tools=_declared_tools(router_backend),
                startup_timeout_s=router_backend.startup_timeout_s,
                call_timeout_s=router_backend.call_timeout_s,
                idle_ttl_s=router_backend.idle_ttl_s,
            )
        )
    return configs


def capability_receipts_from_evaluations(
    evaluations: Iterable[BackendEvaluation],
    runtimes: Mapping[str, BackendRuntime] | None = None,
) -> list[dict[str, Any]]:
    runtime_rows = runtimes or {}
    return [
        _receipt(evaluation, runtime_rows.get(evaluation.backend_id)) for evaluation in evaluations
    ]


def _evaluate_backend(
    backend: DiscoveredBackend,
    settings: RouterSettings,
    env_resolver: EnvResolver,
    npx_available: bool,
    *,
    ignore_runtime_fingerprint: bool = False,
) -> BackendEvaluation:
    parsed_url = urlparse(backend.url or "")
    command_name = _command_name(backend.command)
    url_scheme = parsed_url.scheme.lower() or None
    url_host = _normalize_host(parsed_url.hostname)
    adapter = _adapter_for_backend(command_name, backend.url)
    transport = _transport_name(adapter, url_scheme)
    router_backend = settings.backends.get(backend.backend_id)
    canonical_url = _canonical_remote_url(parsed_url) if backend.url else None

    diagnostics: list[str] = []
    reasons: list[str] = []
    eligibility_proof: list[dict[str, str]] = []
    configuration_proof: list[dict[str, str]] = []
    runtime_proof: list[dict[str, str]] = []

    tier = T1_OBSERVED
    activation_level = DISCOVERED

    _check(
        eligibility_proof,
        "codex_enabled",
        backend.enabled_in_codex,
        "Codex profile row is enabled",
        "enabled=true" if backend.enabled_in_codex else "enabled=false",
    )
    if not backend.enabled_in_codex:
        tier = T0_BLOCKED
        diagnostics.append("disabled_in_codex")
        reasons.append("disabled_in_codex")
    elif adapter is None:
        tier = T0_BLOCKED
        diagnostics.append("missing_command_or_url")
        reasons.append("missing_command_or_url")
        _check(
            eligibility_proof,
            "transport_present",
            False,
            "Backend defines command or URL",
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
            parsed_url,
            url_scheme,
            url_host,
            npx_available,
            diagnostics,
            reasons,
            eligibility_proof,
        )

    env_contract = _env_contract(backend, router_backend, env_resolver)
    if activation_level == ELIGIBLE:
        tier, activation_level = _promote_configured(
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

    runtime_contract = _runtime_contract(
        backend,
        settings,
        router_backend,
        adapter,
        canonical_url,
        command_name,
        env_contract,
        npx_available,
    )
    if activation_level == CONFIGURED:
        tier, activation_level = _promote_runtime_approved(
            router_backend,
            runtime_contract,
            tier,
            activation_level,
            diagnostics,
            reasons,
            runtime_proof,
            ignore_runtime_fingerprint=ignore_runtime_fingerprint,
        )
    else:
        _check(
            runtime_proof,
            "configured_before_runtime",
            False,
            "Only configured backends can be runtime approved",
            "not configured",
            skipped=True,
        )

    transport_summary = {
        "transport": transport,
        "adapter": adapter or "unsupported",
        "command_name": command_name,
        "args_count": max(0, len(backend.command) - 1),
        "url_scheme": url_scheme,
        "url_host": url_host,
    }
    return BackendEvaluation(
        backend=backend,
        router_backend=router_backend,
        adapter=adapter,
        transport=transport,
        transport_summary=transport_summary,
        env_contract=env_contract,
        runtime_contract=runtime_contract,
        proof={
            "eligibility": eligibility_proof,
            "configuration": configuration_proof,
            "runtime": runtime_proof,
        },
        diagnostics=diagnostics,
        reasons=reasons,
        trust_tier=tier,
        activation_level=activation_level,
        canonical_url=canonical_url,
    )


def _classify_direct_stdio(
    settings: RouterSettings,
    diagnostics: list[str],
    reasons: list[str],
    proof: list[dict[str, str]],
) -> tuple[str, str]:
    allowed = DIRECT_STDIO in _normalized_set(settings.adapter_allowlist)
    _check(proof, "direct_stdio_adapter_allowed", allowed, "direct_stdio allowlist", DIRECT_STDIO)
    if not allowed:
        diagnostics.append("adapter_not_allowlisted:direct_stdio")
        reasons.append("adapter_not_allowlisted")
        return T1_OBSERVED, DISCOVERED
    return T2_LOCAL_CANDIDATE, ELIGIBLE


def _classify_mcp_remote(
    settings: RouterSettings,
    parsed_url,
    url_scheme: str | None,
    url_host: str | None,
    npx_available: bool,
    diagnostics: list[str],
    reasons: list[str],
    proof: list[dict[str, str]],
) -> tuple[str, str]:
    if parsed_url.username or parsed_url.password or parsed_url.query or parsed_url.fragment:
        diagnostics.append("remote_url_has_unsafe_parts")
        reasons.append("remote_url_has_unsafe_parts")
        _check(
            proof,
            "remote_url_has_no_secret_parts",
            False,
            "Remote URL must not include userinfo, query, or fragment",
            "unsafe_parts_present",
        )
        return T1_OBSERVED, DISCOVERED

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
        return T0_BLOCKED, DISCOVERED

    remote_allowed = MCP_REMOTE in _normalized_set(settings.adapter_allowlist)
    supported_scheme = url_scheme in {"http", "https"}
    host_allowed = bool(url_host and url_host in _normalized_set(settings.allowed_remote_hosts))
    bridge_available = npx_available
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

    if not (remote_allowed and supported_scheme and host_allowed and bridge_available):
        return T1_OBSERVED, DISCOVERED
    return T3_TRUSTED_REMOTE_CANDIDATE, ELIGIBLE


def _promote_configured(
    router_backend: RouterBackendSettings | None,
    env_contract: dict[str, Any],
    tier: str,
    activation_level: str,
    diagnostics: list[str],
    reasons: list[str],
    proof: list[dict[str, str]],
) -> tuple[str, str]:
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
        "required_env_injectable",
        env_ready,
        "required_env keys must be visible and explicitly env_allowlisted",
        f"missing_count={len(env_contract['missing_env_keys'])}",
    )
    if not env_ready:
        diagnostics.append("required_env_not_injectable")
        diagnostics.append("required_env_missing")
        reasons.append("required_env_not_injectable")
        return tier, activation_level

    return T4_CONFIGURED_BACKEND, CONFIGURED


def _promote_runtime_approved(
    router_backend: RouterBackendSettings | None,
    runtime_contract: dict[str, Any],
    tier: str,
    activation_level: str,
    diagnostics: list[str],
    reasons: list[str],
    proof: list[dict[str, str]],
    *,
    ignore_runtime_fingerprint: bool,
) -> tuple[str, str]:
    if router_backend is None:
        return tier, activation_level
    _check(
        proof,
        "runtime_enabled",
        router_backend.runtime_enabled,
        "runtime_enabled must be true",
        "runtime_enabled=true" if router_backend.runtime_enabled else "runtime_enabled=false",
    )
    if not router_backend.runtime_enabled:
        diagnostics.append("runtime_not_enabled")
        reasons.append("runtime_not_enabled")
        return tier, activation_level

    fingerprint_match = (
        bool(router_backend.runtime_fingerprint)
        and router_backend.runtime_fingerprint == runtime_contract["expected_runtime_fingerprint"]
    )
    if ignore_runtime_fingerprint:
        fingerprint_match = True
    _check(
        proof,
        "runtime_fingerprint_match",
        fingerprint_match,
        "runtime_fingerprint must match the current canonical runtime contract",
        "match" if fingerprint_match else "mismatch",
    )
    if not fingerprint_match:
        diagnostics.append("runtime_fingerprint_mismatch")
        reasons.append("runtime_fingerprint_mismatch")
        return tier, activation_level

    gates_ok = not runtime_contract["gate_failures"]
    _check(
        proof,
        "runtime_gates_pass",
        gates_ok,
        "Runtime gates must pass before compilation",
        f"failure_count={len(runtime_contract['gate_failures'])}",
    )
    if not gates_ok:
        diagnostics.extend(runtime_contract["gate_failures"])
        reasons.extend(runtime_contract["gate_failures"])
        return tier, activation_level

    return T5_RUNTIME_APPROVED, RUNTIME_APPROVED


def _runtime_contract(
    backend: DiscoveredBackend,
    settings: RouterSettings,
    router_backend: RouterBackendSettings | None,
    adapter: str | None,
    canonical_url: str | None,
    command_name: str | None,
    env_contract: dict[str, Any],
    npx_available: bool,
) -> dict[str, Any]:
    gate_failures: list[str] = []
    if router_backend is not None and adapter == MCP_REMOTE:
        parsed = urlparse(backend.url or "")
        host = _normalize_host(parsed.hostname)
        allowed_paths = settings.allowed_remote_paths.get(host or "", set())
        if parsed.scheme != "https":
            gate_failures.append("runtime_remote_https_required")
        if host not in _normalized_set(settings.allowed_remote_hosts):
            gate_failures.append("runtime_remote_host_not_allowlisted")
        if parsed.path not in allowed_paths:
            gate_failures.append("runtime_remote_path_not_allowlisted")
        if parsed.username or parsed.password or parsed.query or parsed.fragment:
            gate_failures.append("runtime_remote_url_has_unsafe_parts")
        if not npx_available:
            gate_failures.append("runtime_mcp_remote_bridge_missing")
    elif router_backend is not None and adapter == DIRECT_STDIO:
        command_allowed = bool(
            command_name
            and (
                command_name in router_backend.command_allowlist
                or (backend.command and backend.command[0] in router_backend.command_allowlist)
            )
        )
        if not command_allowed:
            gate_failures.append("runtime_command_not_allowlisted")
        if not _argv_allowed(backend.command, router_backend.argv_allowlist):
            gate_failures.append("runtime_argv_not_allowlisted")
        if _arg_denied(backend.command, router_backend.arg_deny_patterns):
            gate_failures.append("runtime_arg_deny_pattern")
    elif router_backend is not None:
        gate_failures.append("runtime_transport_unsupported")

    payload = _runtime_fingerprint_payload(
        backend,
        router_backend,
        adapter,
        canonical_url,
        command_name,
        env_contract,
        settings,
    )
    expected = _hash_payload(payload)
    return {
        "runtime_enabled": bool(router_backend.runtime_enabled) if router_backend else False,
        "expected_runtime_fingerprint": expected,
        "runtime_fingerprint_match": bool(
            router_backend
            and router_backend.runtime_fingerprint
            and router_backend.runtime_fingerprint == expected
        ),
        "gate_failures": gate_failures,
    }


def _runtime_fingerprint_payload(
    backend: DiscoveredBackend,
    router_backend: RouterBackendSettings | None,
    adapter: str | None,
    canonical_url: str | None,
    command_name: str | None,
    env_contract: dict[str, Any],
    settings: RouterSettings,
) -> dict[str, Any]:
    tool_risks = router_backend.tool_risks if router_backend else {}
    allowed_tools = sorted(router_backend.allowed_tools) if router_backend else []
    return {
        "config_hash": backend.config_hash,
        "adapter": adapter,
        "protocol": BackendProtocol.MCP_STDIO.value,
        "command_name": command_name,
        "command_hash": _hash_payload(backend.command) if backend.command else None,
        "args_count": max(0, len(backend.command) - 1),
        "url_hash": _hash_payload(canonical_url) if canonical_url else None,
        "remote_host": urlparse(canonical_url or "").hostname,
        "remote_path_hash": _hash_payload(urlparse(canonical_url or "").path)
        if canonical_url
        else None,
        "env_keys": env_contract["injectable_env_keys"],
        "allowed_tools_hash": _hash_payload(allowed_tools),
        "tool_risks_hash": _hash_payload({key: tool_risks[key] for key in sorted(tool_risks)}),
        "router_backend_enabled": bool(router_backend.enabled) if router_backend else False,
        "runtime_enabled_required": True,
        "allow_unknown_tools": bool(router_backend.allow_unknown_tools)
        if router_backend
        else False,
        "allow_write_tools": bool(router_backend.allow_write_tools) if router_backend else False,
        "startup_timeout_s": router_backend.startup_timeout_s if router_backend else None,
        "call_timeout_s": router_backend.call_timeout_s if router_backend else None,
        "idle_ttl_s": router_backend.idle_ttl_s if router_backend else None,
        "allowed_remote_hosts": sorted(_normalized_set(settings.allowed_remote_hosts)),
    }


def _env_contract(
    backend: DiscoveredBackend,
    router_backend: RouterBackendSettings | None,
    env_resolver: EnvResolver,
) -> dict[str, Any]:
    env_keys = sorted({str(key) for key in backend.env_keys})
    required_env = sorted(router_backend.required_env) if router_backend else []
    env_allowlist = sorted(router_backend.env_allowlist) if router_backend else []
    resolver_keys = sorted(env_resolver.available_keys())
    candidate_keys = set(env_keys)
    if resolver_keys:
        candidate_keys &= set(resolver_keys)
    injectable = sorted(set(env_allowlist) & candidate_keys)
    return {
        "env_keys": env_keys,
        "required_env": required_env,
        "missing_env_keys": sorted(set(required_env) - set(injectable)),
        "injectable_env_keys": injectable,
        "resolver_key_count": len(resolver_keys),
    }


def _receipt(evaluation: BackendEvaluation, runtime: BackendRuntime | None) -> dict[str, Any]:
    runtime_overlay = _runtime_overlay(runtime)
    return {
        "schema_version": OBSERVABILITY_SCHEMA_VERSION,
        "backend_id": evaluation.backend_id,
        "profile": evaluation.profile,
        "server": evaluation.server,
        "trust_tier": evaluation.trust_tier,
        "activation_level": evaluation.activation_level,
        "source_provenance": {
            "source_type": evaluation.source_type,
            "source_file": evaluation.source_file,
            "config_hash": evaluation.config_hash,
            "config_stale": False,
            "enabled_in_codex": evaluation.enabled_in_codex,
            "auto_path_count": evaluation.auto_path_count,
        },
        "transport_summary": evaluation.transport_summary,
        "env_contract": evaluation.env_contract,
        "runtime_contract": evaluation.runtime_contract,
        "activation_gate": {
            "eligible": evaluation.eligible,
            "configured": evaluation.configured,
            "runtime_approved": evaluation.trust_tier == T5_RUNTIME_APPROVED,
            "start_allowed": evaluation.trust_tier == T5_RUNTIME_APPROVED,
            "call_allowed": evaluation.trust_tier == T5_RUNTIME_APPROVED,
            "reasons": evaluation.reasons,
        },
        "runtime_overlay": runtime_overlay,
        "proof": evaluation.proof,
        "diagnostics": evaluation.diagnostics,
        "adapter": evaluation.adapter,
        "command_name": evaluation.transport_summary["command_name"],
        "args_count": evaluation.transport_summary["args_count"],
        "url_scheme": evaluation.transport_summary["url_scheme"],
        "url_host": evaluation.transport_summary["url_host"],
        "env_keys": evaluation.env_contract["env_keys"],
        "auto_path_count": evaluation.auto_path_count,
        "router_config_present": evaluation.router_config_present,
        "enabled_in_router_config": evaluation.enabled_in_router_config,
        "allowed_tools_count": evaluation.allowed_tools_count,
    }


def _runtime_overlay(runtime: BackendRuntime | None) -> dict[str, Any]:
    if runtime is None:
        return {
            "state": "COLD",
            "runtime_present": False,
            "startup_ms": None,
            "call_count": 0,
            "last_used_at": None,
            "failure_reason": None,
        }
    return {
        "state": runtime.state.value,
        "runtime_present": True,
        "startup_ms": runtime.startup_ms,
        "call_count": runtime.call_count,
        "last_used_at": runtime.last_used_at,
        "failure_reason": redact_text(runtime.failure_reason)[:240]
        if runtime.failure_reason
        else None,
    }


def _declared_tools(router_backend: RouterBackendSettings) -> list[dict[str, Any]]:
    rows = []
    for tool_name in sorted(router_backend.allowed_tools):
        rows.append(
            {
                "name": tool_name,
                "description": f"Router allowlisted tool: {tool_name}",
                "risk": router_backend.tool_risks.get(tool_name, "unknown"),
                "requiresAuth": bool(router_backend.required_env),
            }
        )
    return rows


def _argv_allowed(command: list[str], argv_allowlist: list[list[str]]) -> bool:
    if not argv_allowlist:
        return len(command) == 1
    return any(command == row for row in argv_allowlist)


def _arg_denied(command: list[str], patterns: list[str]) -> bool:
    for pattern in patterns:
        compiled = re.compile(pattern)
        if any(compiled.search(item) for item in command):
            return True
    return False


def _canonical_remote_url(parsed) -> str | None:
    if not parsed.scheme or not parsed.hostname:
        return None
    path = parsed.path or "/"
    return urlunparse((parsed.scheme.lower(), parsed.hostname.lower(), path, "", "", ""))


def _adapter_for_backend(command_name: str | None, url: str | None) -> str | None:
    if url:
        return MCP_REMOTE
    if command_name:
        return DIRECT_STDIO
    return None


def _transport_name(adapter: str | None, url_scheme: str | None) -> str:
    if adapter == DIRECT_STDIO:
        return "stdio"
    if adapter == MCP_REMOTE and url_scheme in {"http", "https"}:
        return url_scheme
    return "unknown"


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


def _check(
    rows: list[dict[str, str]],
    check: str,
    passed: bool,
    rule: str,
    evidence: str,
    *,
    skipped: bool = False,
) -> None:
    result = "skip" if skipped else "pass" if passed else "fail"
    rows.append({"check": check, "result": result, "rule": rule, "evidence": evidence})


def _hash_payload(value: Any) -> str:
    payload = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return f"sha256:{hashlib.sha256(payload.encode('utf-8')).hexdigest()}"
