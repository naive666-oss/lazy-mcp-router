from __future__ import annotations

import hashlib
import json
import os
import sys
import time
import tomllib
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from lazy_mcp_router.backend_compiler import (
    T5_RUNTIME_APPROVED,
    MappingEnvResolver,
    capability_receipts_from_evaluations,
    compile_backend_configs,
    evaluate_backends,
    runtime_fingerprint_for,
)
from lazy_mcp_router.codex_config import CodexScanResult, DiscoveredBackend, ScannerDiagnostic
from lazy_mcp_router.control import ControlPlane
from lazy_mcp_router.redaction import redact, redact_text_with_report
from lazy_mcp_router.router import LazyMcpRouter
from lazy_mcp_router.router_config import RouterBackendSettings, RouterSettings, load_router_config
from lazy_mcp_router.router_factory import build_audit_log

ACTIVATION_SCHEMA_VERSION = "step10.activation.v1"
ACTIVATION_REPORT_SCHEMA_VERSION = "step10.activation_report.v1"
DEFAULT_ACTIVATION_MANIFEST = Path("router.activation.toml")
DEFAULT_ROUTER_CONFIG_OUTPUT = Path("router.config.toml")


@dataclass(frozen=True)
class ActivationBackend:
    profile: str
    server: str
    kind: str
    command: list[str]
    url: str | None
    allowed_tools: set[str]
    tool_risks: dict[str, str]
    env_keys: set[str]
    ignored_env_values: list[str]
    required_env: set[str]
    env_allowlist: set[str]
    allow_unknown_tools: bool
    allow_write_tools: bool
    enabled: bool
    startup_timeout_s: float
    call_timeout_s: float
    idle_ttl_s: float

    @property
    def backend_id(self) -> str:
        return f"{self.profile}::{self.server}"


@dataclass(frozen=True)
class ActivationManifest:
    source_path: Path
    exists: bool
    name: str
    backends: list[ActivationBackend]
    real_canary: ActivationCanary | None
    diagnostics: list[str]


@dataclass(frozen=True)
class ActivationCanary:
    profile: str
    server: str
    tool_query: str
    arguments: dict[str, Any]

    @property
    def backend_id(self) -> str:
        return f"{self.profile}::{self.server}"


@dataclass(frozen=True)
class ActivationEnvelope:
    ok: bool
    manifest_summary: dict[str, Any]
    router_config_plan: dict[str, Any]
    shadow_profile_plan: dict[str, Any]
    capability_readiness: dict[str, Any]
    t5_readiness: dict[str, Any]
    blocked_reasons: list[str]
    secret_redaction_proof: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": ACTIVATION_SCHEMA_VERSION,
            "ok": self.ok,
            "manifest_summary": self.manifest_summary,
            "router_config_plan": self.router_config_plan,
            "shadow_profile_plan": self.shadow_profile_plan,
            "capability_readiness": self.capability_readiness,
            "t5_readiness": self.t5_readiness,
            "blocked_reasons": self.blocked_reasons,
            "secret_redaction_proof": self.secret_redaction_proof,
        }


def load_activation_manifest(path: Path | None = None) -> ActivationManifest:
    manifest_path = path or DEFAULT_ACTIVATION_MANIFEST
    if not manifest_path.exists():
        return ActivationManifest(
            source_path=DEFAULT_ACTIVATION_MANIFEST,
            exists=False,
            name="default",
            backends=[],
            real_canary=None,
            diagnostics=["manifest_missing"],
        )

    try:
        data = tomllib.loads(manifest_path.read_text(encoding="utf-8"))
    except Exception as exc:
        return ActivationManifest(
            source_path=manifest_path,
            exists=True,
            name="invalid",
            backends=[],
            real_canary=None,
            diagnostics=[f"manifest_parse_error:{type(exc).__name__}"],
        )

    rows = data.get("backends") if isinstance(data.get("backends"), list) else []
    diagnostics: list[str] = []
    activation = data.get("activation") if isinstance(data.get("activation"), dict) else {}
    real_canary = _parse_real_canary(data.get("real_canary"), diagnostics)
    backends: list[ActivationBackend] = []
    for index, row in enumerate(rows):
        if not isinstance(row, dict):
            diagnostics.append(f"backend_{index}_not_object")
            continue
        backend = _parse_backend(row, index, diagnostics)
        if backend is not None:
            backends.append(backend)

    return ActivationManifest(
        source_path=manifest_path,
        exists=True,
        name=str(activation.get("name", "default")),
        backends=backends,
        real_canary=real_canary,
        diagnostics=diagnostics,
    )


def compile_activation(
    manifest_path: Path | None = None,
    *,
    write_router_config: bool = False,
    router_config_path: Path | None = None,
    npx_available: bool | None = True,
) -> ActivationEnvelope:
    manifest = load_activation_manifest(manifest_path)
    scan = _scan_from_manifest(manifest)
    resolver = MappingEnvResolver(_manifest_env(manifest))
    settings = _settings_from_manifest(manifest, resolver=resolver, npx_available=npx_available)
    evaluations = evaluate_backends(
        scan.backends,
        settings,
        env_resolver=resolver,
        npx_available=npx_available,
    )
    capabilities = capability_receipts_from_evaluations(evaluations)
    t5_count = sum(1 for evaluation in evaluations if evaluation.trust_tier == T5_RUNTIME_APPROVED)
    blocked_reasons = sorted(
        {
            reason
            for evaluation in evaluations
            for reason in evaluation.reasons
            if evaluation.trust_tier != T5_RUNTIME_APPROVED
        }
    )
    if not manifest.exists:
        blocked_reasons.append("manifest_missing")
    blocked_reasons.extend(manifest.diagnostics)
    blocked_reasons = sorted(set(blocked_reasons))

    output_path = router_config_path or DEFAULT_ROUTER_CONFIG_OUTPUT
    config_text = _router_config_toml(settings, evaluations)
    proof = _secret_redaction_proof(
        manifest,
        capabilities,
        config_text if write_router_config else "",
    )
    write_performed = bool(
        write_router_config
        and manifest.exists
        and manifest.backends
        and t5_count
        and not proof["config_secret_value_leaked"]
    )
    if write_performed:
        output_path.write_text(config_text, encoding="utf-8")

    capability_readiness = {
        "backend_count": len(evaluations),
        "t5_runtime_approved_count": t5_count,
        "capability_count": len(capabilities),
        "blocked_count": len(evaluations) - t5_count,
        "items": capabilities,
    }
    ok = bool(
        manifest.exists and manifest.backends and t5_count and not proof["secret_value_leaked"]
    )
    return ActivationEnvelope(
        ok=ok,
        manifest_summary={
            "source_path": str(manifest.source_path),
            "name": manifest.name,
            "backend_count": len(manifest.backends),
            "synthetic_backend_count": sum(
                backend.kind == "synthetic" for backend in manifest.backends
            ),
        },
        router_config_plan={
            "output_path": str(output_path),
            "write_requested": write_router_config,
            "write_performed": write_performed,
            "backend_count": len(settings.backends),
            "t5_backend_count": t5_count,
            "secret_values_written": proof["config_secret_value_leaked"],
            "backends": [
                {
                    "backend_id": evaluation.backend_id,
                    "trust_tier": evaluation.trust_tier,
                    "activation_level": evaluation.activation_level,
                    "allowed_tools_count": evaluation.allowed_tools_count,
                    "runtime_fingerprint_present": bool(
                        settings.backends.get(evaluation.backend_id)
                        and settings.backends[evaluation.backend_id].runtime_fingerprint
                    ),
                }
                for evaluation in evaluations
            ],
        },
        shadow_profile_plan={
            "source": "activation_manifest",
            "codex_scan_backend_count": len(scan.backends),
            "diagnostics": [diagnostic.code for diagnostic in scan.diagnostics],
            "backends": [
                {
                    "backend_id": backend.backend_id,
                    "source_type": backend.source_type,
                    "enabled_in_codex": backend.enabled_in_codex,
                    "command_name": _command_name(backend.command),
                    "args_count": max(0, len(backend.command) - 1),
                    "url_host": urlparse(backend.url or "").hostname,
                    "env_keys": sorted(backend.env_keys),
                }
                for backend in scan.backends
            ],
        },
        capability_readiness=capability_readiness,
        t5_readiness={
            "ready": t5_count > 0,
            "runtime_approved_backend_ids": [
                evaluation.backend_id
                for evaluation in evaluations
                if evaluation.trust_tier == T5_RUNTIME_APPROVED
            ],
        },
        blocked_reasons=blocked_reasons,
        secret_redaction_proof=proof,
    )


def activation_report(
    manifest_path: Path | None = None,
    *,
    npx_available: bool | None = True,
) -> dict[str, Any]:
    manifest = load_activation_manifest(manifest_path)
    scan = _scan_from_manifest(manifest)
    resolver = MappingEnvResolver(_manifest_env(manifest))
    settings = _settings_from_manifest(manifest, resolver=resolver, npx_available=npx_available)
    evaluations = evaluate_backends(
        scan.backends,
        settings,
        env_resolver=resolver,
        npx_available=npx_available,
    )
    configs = compile_backend_configs(evaluations, env_resolver=resolver)
    router = LazyMcpRouter(
        configs,
        capabilities=capability_receipts_from_evaluations(evaluations),
    )
    try:
        control = ControlPlane(router)
        steps: list[dict[str, Any]] = []
        gates: list[dict[str, Any]] = [
            {
                "id": "manifest",
                "status": "ready" if manifest.exists and not manifest.diagnostics else "blocked",
                "reason": None if manifest.exists else "manifest missing",
                "counts": {"backend_count": len(manifest.backends)},
            },
            {
                "id": "t5_runtime",
                "status": "ready" if configs else "blocked",
                "reason": None if configs else "no runtime-approved backends",
                "counts": {"backend_count": len(configs)},
            },
        ]
        synthetic_backend_ids = {
            backend.backend_id for backend in manifest.backends if backend.profile == "synthetic"
        } or {backend.backend_id for backend in manifest.backends if backend.kind == "synthetic"}
        search = control.execute("search_tools", {"query": "echo synthetic", "limit": 10}).to_dict()
        steps.append(search)
        tool_id = _first_tool_id(search, backend_ids=synthetic_backend_ids)
        if tool_id:
            steps.append(control.execute("load_tool", {"tool_id": tool_id}).to_dict())
            steps.append(
                control.execute(
                    "call_tool",
                    {"tool_id": tool_id, "arguments": {"message": "activation canary"}},
                ).to_dict()
            )
        ok = bool(steps and all(step["ok"] for step in steps) and len(steps) == 3)
        synthetic = {
            "status": "ready" if ok else "blocked",
            "reason": None if ok else "synthetic canary failed",
            "counts": {"step_count": len(steps), "backend_count": len(configs)},
            "profile_id": "synthetic",
            "backend_id": next(iter(sorted(synthetic_backend_ids)), None),
        }
        real_canary, real_steps = _run_real_canary(control, configs, manifest.real_canary)
        real_status = real_canary["status"]
        blocked_reasons = [] if ok else ["synthetic_canary_failed"]
        if real_status == "blocked":
            blocked_reasons.append(real_canary["reason"] or "real_canary_failed")
        gate_statuses = [gate["status"] for gate in gates] + [synthetic["status"], real_status]
        gate_counts = {
            "ready": sum(1 for status in gate_statuses if status == "ready"),
            "blocked": sum(1 for status in gate_statuses if status == "blocked"),
            "warn": sum(1 for status in gate_statuses if status == "warn"),
        }
        ready_for_step11 = bool(ok and real_status == "ready")
        return {
            "schema_version": ACTIVATION_REPORT_SCHEMA_VERSION,
            "ts": time.time(),
            "status": "ready" if ok else "blocked",
            "ok": ok,
            "ready_for_step11": ready_for_step11,
            "backend_count": len(configs),
            "gate_counts": gate_counts,
            "gates": gates,
            "synthetic_canary": synthetic,
            "real_canary": real_canary,
            "steps": steps,
            "real_steps": real_steps,
            "blocked_reasons": blocked_reasons,
        }
    finally:
        router.close()


def build_router_from_activation_manifest(
    manifest_path: Path | None = None,
    *,
    config_path: Path | None = None,
    npx_available: bool | None = True,
) -> LazyMcpRouter:
    manifest = load_activation_manifest(manifest_path)
    scan = _scan_from_manifest(manifest)
    resolver = MappingEnvResolver(_manifest_env(manifest))
    settings = _settings_from_manifest(manifest, resolver=resolver, npx_available=npx_available)
    if config_path is not None:
        settings = replace(settings, receipts=load_router_config(config_path).receipts)
    evaluations = evaluate_backends(
        scan.backends,
        settings,
        env_resolver=resolver,
        npx_available=npx_available,
    )
    configs = compile_backend_configs(evaluations, env_resolver=resolver)

    def capability_provider(runtimes):
        return capability_receipts_from_evaluations(evaluations, runtimes)

    config_dir = config_path.parent if config_path is not None else Path.cwd()
    return LazyMcpRouter(
        configs,
        audit=build_audit_log(settings, config_dir=config_dir),
        capability_provider=capability_provider,
    )


def _parse_backend(
    row: dict[str, Any],
    index: int,
    diagnostics: list[str],
) -> ActivationBackend | None:
    profile = str(row.get("profile", "activation"))
    server = str(row.get("server", f"backend_{index}"))
    command = _command_list(row)
    url = str(row["url"]) if row.get("url") else None
    if not command and not url:
        diagnostics.append(f"{profile}::{server}:missing_transport")
        return None
    legacy_env = _string_dict(row.get("env"))
    backend_id = f"{profile}::{server}"
    if legacy_env:
        diagnostics.append(f"{backend_id}:manifest_env_values_ignored")
    env_keys = set(_string_list(row.get("env_keys"), sorted(legacy_env)))
    is_remote = bool(url)
    return ActivationBackend(
        profile=profile,
        server=server,
        kind=str(row.get("kind", "remote" if url else "local")),
        command=command,
        url=url,
        allowed_tools=set(_string_list(row.get("allowed_tools"))),
        tool_risks=_string_dict(row.get("tool_risks")),
        env_keys=env_keys,
        ignored_env_values=sorted(legacy_env.values()),
        required_env=set(_string_list(row.get("required_env"), sorted(env_keys))),
        env_allowlist=set(_string_list(row.get("env_allowlist"), sorted(env_keys))),
        allow_unknown_tools=row.get("allow_unknown_tools", False) is True,
        allow_write_tools=row.get("allow_write_tools", False) is True,
        enabled=row.get("enabled", True) is not False,
        startup_timeout_s=_float(row.get("startup_timeout_s"), 45.0 if is_remote else 3.0),
        call_timeout_s=_float(row.get("call_timeout_s"), 45.0 if is_remote else 3.0),
        idle_ttl_s=_float(row.get("idle_ttl_s"), 60.0 if is_remote else 5.0),
    )


def _parse_real_canary(value: Any, diagnostics: list[str]) -> ActivationCanary | None:
    if value is None:
        return None
    if not isinstance(value, dict):
        diagnostics.append("real_canary_not_object")
        return None
    profile = str(value.get("profile") or "repo-ops")
    server = str(value.get("server") or "")
    if not server:
        diagnostics.append("real_canary_missing_server")
        return None
    arguments = value.get("arguments", {})
    if arguments is None:
        arguments = {}
    if not isinstance(arguments, dict):
        diagnostics.append("real_canary_arguments_not_object")
        return None
    if _arguments_contain_secret(arguments):
        diagnostics.append("real_canary_arguments_secret_like")
        return None
    return ActivationCanary(
        profile=profile,
        server=server,
        tool_query=str(value.get("tool_query") or value.get("query") or ""),
        arguments=dict(arguments),
    )


def _scan_from_manifest(manifest: ActivationManifest) -> CodexScanResult:
    return CodexScanResult(
        backends=[
            DiscoveredBackend(
                profile=backend.profile,
                server=backend.server,
                source_file=str(manifest.source_path),
                source_type="activation_manifest",
                config_hash=_safe_config_hash(backend),
                enabled_in_codex=backend.enabled,
                command=backend.command,
                url=backend.url,
                env_keys=sorted(backend.env_keys),
            )
            for backend in manifest.backends
        ],
        diagnostics=[
            ScannerDiagnostic(
                severity="warn",
                code=diagnostic,
                message=diagnostic,
                source_file=manifest.source_path.name,
            )
            for diagnostic in manifest.diagnostics
        ],
        auto_rules=[],
    )


def _settings_from_manifest(
    manifest: ActivationManifest,
    *,
    resolver: MappingEnvResolver,
    npx_available: bool | None,
) -> RouterSettings:
    scan = _scan_from_manifest(manifest)
    backends = {
        backend.backend_id: RouterBackendSettings(
            enabled=backend.enabled,
            runtime_enabled=False,
            allowed_tools=set(backend.allowed_tools),
            tool_risks=dict(backend.tool_risks),
            required_env=set(backend.required_env),
            env_allowlist=set(backend.env_allowlist),
            allow_unknown_tools=backend.allow_unknown_tools,
            allow_write_tools=backend.allow_write_tools,
            command_allowlist={backend.command[0]} if backend.command else set(),
            argv_allowlist=[backend.command]
            if backend.command and _command_has_no_secret(backend.command)
            else [],
            startup_timeout_s=backend.startup_timeout_s,
            call_timeout_s=backend.call_timeout_s,
            idle_ttl_s=backend.idle_ttl_s,
        )
        for backend in manifest.backends
    }
    remote_hosts = {
        parsed.hostname.lower()
        for backend in manifest.backends
        if backend.url and (parsed := urlparse(backend.url)).hostname
    }
    remote_paths: dict[str, set[str]] = {}
    for backend in manifest.backends:
        if not backend.url:
            continue
        parsed = urlparse(backend.url)
        if parsed.hostname:
            remote_paths.setdefault(parsed.hostname.lower(), set()).add(parsed.path or "/")
    settings = RouterSettings(
        adapter_allowlist={"direct_stdio", "mcp_remote"},
        allowed_remote_hosts=remote_hosts or {"gitmcp.io"},
        allowed_remote_paths=remote_paths or {"gitmcp.io": {"/docs"}},
        backends=backends,
    )
    fingerprints: dict[str, RouterBackendSettings] = {}
    discovered_by_id = {backend.backend_id: backend for backend in scan.backends}
    for backend_id, router_backend in settings.backends.items():
        discovered = discovered_by_id[backend_id]
        fingerprint = runtime_fingerprint_for(
            discovered,
            settings,
            env_resolver=resolver,
            npx_available=npx_available,
        )
        fingerprints[backend_id] = replace(
            router_backend,
            runtime_enabled=True,
            runtime_fingerprint=fingerprint,
        )
    return replace(settings, backends=fingerprints)


def _router_config_toml(settings: RouterSettings, evaluations) -> str:
    lines = [
        "[router]",
        f"adapter_allowlist = {_toml_list(sorted(settings.adapter_allowlist))}",
        f"allowed_remote_hosts = {_toml_list(sorted(settings.allowed_remote_hosts))}",
        "",
        "[router.receipts]",
        f"enabled = {_toml_bool(settings.receipts.enabled)}",
        f"path = {_toml_string(str(settings.receipts.path))}",
        f"memory_limit = {settings.receipts.memory_limit}",
        f"max_disk_receipts = {settings.receipts.max_disk_receipts}",
        f"max_file_bytes = {settings.receipts.max_file_bytes}",
        f"file_mode = {_toml_string(settings.receipts.file_mode)}",
        "",
        "[router.allowed_remote_paths]",
    ]
    for host, paths in sorted(settings.allowed_remote_paths.items()):
        lines.append(f"{_toml_key(host)} = {_toml_list(sorted(paths))}")
    lines.append("")
    evaluation_by_id = {evaluation.backend_id: evaluation for evaluation in evaluations}
    for backend_id, backend in sorted(settings.backends.items()):
        evaluation = evaluation_by_id.get(backend_id)
        lines.extend(
            [
                f"[router.backends.{_toml_key(backend_id)}]",
                f"enabled = {_toml_bool(backend.enabled)}",
                f"runtime_enabled = {_toml_bool(backend.runtime_enabled)}",
                f"runtime_fingerprint = {_toml_string(backend.runtime_fingerprint or '')}",
                f"allowed_tools = {_toml_list(sorted(backend.allowed_tools))}",
                f"tool_risks = {_toml_inline_table(backend.tool_risks)}",
                f"required_env = {_toml_list(sorted(backend.required_env))}",
                f"env_allowlist = {_toml_list(sorted(backend.env_allowlist))}",
                f"allow_unknown_tools = {_toml_bool(backend.allow_unknown_tools)}",
                f"allow_write_tools = {_toml_bool(backend.allow_write_tools)}",
                f"command_allowlist = {_toml_list(sorted(backend.command_allowlist))}",
                f"argv_allowlist = {_toml_matrix(backend.argv_allowlist)}",
                'arg_deny_patterns = ["(?i)(token|secret|password|api[_-]?key)=?"]',
                f"startup_timeout_s = {backend.startup_timeout_s:g}",
                f"call_timeout_s = {backend.call_timeout_s:g}",
                f"idle_ttl_s = {backend.idle_ttl_s:g}",
                "# activation_trust_tier = "
                f"{_toml_string(evaluation.trust_tier if evaluation else 'unknown')}",
                "",
            ]
        )
    return "\n".join(lines)


def _secret_redaction_proof(
    manifest: ActivationManifest,
    capabilities: list[dict[str, Any]],
    config_text: str,
) -> dict[str, Any]:
    values = sorted(
        {
            value
            for backend in manifest.backends
            for value in [*backend.ignored_env_values, backend.url or ""]
            if value and _looks_secret_source(value)
        }
    )
    rendered = json.dumps(redact(capabilities), ensure_ascii=False, sort_keys=True) + config_text
    leaked = [value for value in values if value in rendered]
    config_leaked = [value for value in values if value in config_text]
    return {
        "secret_source_count": len(values),
        "redaction_checked": True,
        "secret_value_leaked": bool(leaked),
        "config_secret_value_leaked": bool(config_leaked),
        "leaked_value_count": len(leaked),
        "proof": "manifest secret values are excluded or redacted from activation outputs",
    }


def _manifest_env(manifest: ActivationManifest) -> dict[str, str]:
    out: dict[str, str] = {}
    for backend in manifest.backends:
        for key in sorted(backend.env_keys | backend.required_env | backend.env_allowlist):
            if key in os.environ:
                out[key] = os.environ[key]
    return out


def _run_real_canary(
    control: ControlPlane,
    configs,
    canary: ActivationCanary | None,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    if canary is None:
        return {
            "status": "warn",
            "reason": "real canary not configured in Step 10.5 manifest",
            "counts": {"backend_count": 0},
            "profile_id": "repo-ops",
            "backend_id": None,
        }, []
    backend_ids = {config.backend_id for config in configs}
    if canary.backend_id not in backend_ids:
        return {
            "status": "blocked",
            "reason": "real canary backend is not runtime approved",
            "counts": {"backend_count": len(configs)},
            "profile_id": canary.profile,
            "backend_id": canary.backend_id,
        }, []
    steps: list[dict[str, Any]] = []
    search = control.execute(
        "search_tools",
        {"query": canary.tool_query, "limit": 10},
    ).to_dict()
    steps.append(search)
    tool_id = _first_tool_id(search, backend_ids={canary.backend_id})
    if tool_id:
        steps.append(control.execute("load_tool", {"tool_id": tool_id}).to_dict())
        steps.append(
            control.execute(
                "call_tool",
                {"tool_id": tool_id, "arguments": canary.arguments},
            ).to_dict()
        )
    ok = bool(steps and all(step["ok"] for step in steps) and len(steps) == 3)
    return {
        "status": "ready" if ok else "blocked",
        "reason": None if ok else "real canary failed",
        "counts": {"step_count": len(steps), "backend_count": len(configs)},
        "profile_id": canary.profile,
        "backend_id": canary.backend_id,
    }, steps


def _first_tool_id(
    search: dict[str, Any],
    *,
    backend_ids: set[str] | None = None,
) -> str | None:
    items = ((search.get("result") or {}).get("items") or []) if isinstance(search, dict) else []
    for item in items:
        if backend_ids and item.get("backend_id") not in backend_ids:
            continue
        tool_id = item.get("tool_id")
        if isinstance(tool_id, str):
            return tool_id
    return None


def _arguments_contain_secret(arguments: dict[str, Any]) -> bool:
    rendered = json.dumps(arguments, sort_keys=True, ensure_ascii=False)
    redacted, report = redact_text_with_report(rendered)
    return bool(report.rules or redacted != rendered)


def _command_list(row: dict[str, Any]) -> list[str]:
    command = row.get("command")
    if not command:
        return []
    out = [str(command)]
    args = row.get("args")
    if isinstance(args, list):
        out.extend(str(arg) for arg in args)
    return out


def _float(value: Any, default: float) -> float:
    if isinstance(value, bool):
        return default
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _command_name(command: list[str]) -> str | None:
    if not command:
        return None
    return command[0].replace("\\", "/").rsplit("/", 1)[-1]


def _safe_config_hash(backend: ActivationBackend) -> str:
    parsed = urlparse(backend.url or "")
    payload = {
        "profile": backend.profile,
        "server": backend.server,
        "kind": backend.kind,
        "command_name": _command_name(backend.command),
        "args_count": max(0, len(backend.command) - 1),
        "url_scheme": parsed.scheme or None,
        "url_host": parsed.hostname,
        "env_keys": sorted(backend.env_keys),
        "allowed_tools": sorted(backend.allowed_tools),
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return f"sha256:{hashlib.sha256(encoded).hexdigest()}"


def _command_has_no_secret(command: list[str]) -> bool:
    for item in command:
        redacted, report = redact_text_with_report(item)
        if report.rules or redacted != item:
            return False
    return True


def _looks_secret_source(value: str) -> bool:
    redacted, report = redact_text_with_report(value)
    return bool(report.rules or redacted != value or len(value) >= 8)


def _string_list(value: Any, default: list[str] | None = None) -> list[str]:
    if value is None:
        return list(default or [])
    if not isinstance(value, list):
        return []
    return [str(item) for item in value]


def _string_dict(value: Any) -> dict[str, str]:
    if not isinstance(value, dict):
        return {}
    return {str(key): str(item) for key, item in value.items()}


def _toml_key(value: str) -> str:
    return json.dumps(value)


def _toml_string(value: str) -> str:
    return json.dumps(value)


def _toml_bool(value: bool) -> str:
    return "true" if value else "false"


def _toml_list(values: list[str]) -> str:
    return "[" + ", ".join(_toml_string(value) for value in values) + "]"


def _toml_matrix(values: list[list[str]]) -> str:
    return "[" + ", ".join(_toml_list(row) for row in values) + "]"


def _toml_inline_table(values: dict[str, str]) -> str:
    if not values:
        return "{}"
    pairs = (f"{_toml_key(key)} = {_toml_string(values[key])}" for key in sorted(values))
    return "{ " + ", ".join(pairs) + " }"


def synthetic_manifest(path: Path, *, scenario: str = "normal") -> None:
    path.write_text(
        "\n".join(
            [
                "[activation]",
                'name = "synthetic-canary"',
                "",
                "[[backends]]",
                'profile = "synthetic"',
                'server = "canary"',
                'kind = "synthetic"',
                f"command = {_toml_string(sys.executable)}",
                "args = "
                f"{_toml_list(['tests/fixtures/fake_mcp_server.py', '--scenario', scenario])}",
                'allowed_tools = ["echo"]',
                'tool_risks = { echo = "read" }',
                "",
            ]
        ),
        encoding="utf-8",
    )
