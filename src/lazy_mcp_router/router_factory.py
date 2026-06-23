from __future__ import annotations

from pathlib import Path

from lazy_mcp_router.audit import AuditLog
from lazy_mcp_router.backend_compiler import (
    EnvResolver,
    MappingEnvResolver,
    capability_receipts_from_evaluations,
    compile_backend_configs,
    evaluate_backends,
)
from lazy_mcp_router.codex_config import CodexScanResult, scan_codex_configs
from lazy_mcp_router.router import LazyMcpRouter
from lazy_mcp_router.router_config import (
    RouterSettings,
    load_router_config,
    resolve_router_config_path,
)


def build_router_from_scan(
    scan_result: CodexScanResult,
    settings: RouterSettings,
    *,
    config_dir: Path | None = None,
    env_resolver: EnvResolver | None = None,
    npx_available: bool | None = None,
) -> LazyMcpRouter:
    resolver = env_resolver or MappingEnvResolver({})
    evaluations = evaluate_backends(
        scan_result.backends,
        settings,
        env_resolver=resolver,
        npx_available=npx_available,
    )
    configs = compile_backend_configs(evaluations, env_resolver=resolver)

    def capability_provider(runtimes):
        return capability_receipts_from_evaluations(evaluations, runtimes)

    return LazyMcpRouter(
        configs,
        audit=build_audit_log(settings, config_dir=config_dir),
        capability_provider=capability_provider,
    )


def build_router_from_codex(
    *,
    codex_dir: Path | None = None,
    config_path: Path | None = None,
    env_resolver: EnvResolver | None = None,
    npx_available: bool | None = None,
) -> LazyMcpRouter:
    resolved_config_path = resolve_router_config_path(config_path)
    settings = load_router_config(resolved_config_path)
    return build_router_from_scan(
        scan_codex_configs(codex_dir),
        settings,
        config_dir=resolved_config_path.parent,
        env_resolver=env_resolver,
        npx_available=npx_available,
    )


def build_audit_log(settings: RouterSettings, *, config_dir: Path | None = None) -> AuditLog:
    receipts = settings.receipts
    path = None
    if receipts.enabled:
        path = receipts.path
        if not path.is_absolute():
            path = (config_dir or Path.cwd()) / path
    return AuditLog(
        path,
        memory_limit=receipts.memory_limit,
        max_disk_receipts=receipts.max_disk_receipts,
        max_file_bytes=receipts.max_file_bytes,
        file_mode=receipts.file_mode,
    )
