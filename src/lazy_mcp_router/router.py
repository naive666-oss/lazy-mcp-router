from __future__ import annotations

import threading
import time
from collections.abc import Callable, Mapping
from typing import Any

from lazy_mcp_router.audit import AuditLog
from lazy_mcp_router.backend_compiler import OBSERVABILITY_SCHEMA_VERSION
from lazy_mcp_router.models import (
    AuditEvent,
    BackendConfig,
    BackendRuntime,
    BackendState,
    ToolRecord,
    ToolRisk,
    ToolSource,
)
from lazy_mcp_router.redaction import redact_text
from lazy_mcp_router.registry import Registry
from lazy_mcp_router.schema import schema_hash
from lazy_mcp_router.supervisor import BackendSupervisor


class LazyMcpRouter:
    def __init__(
        self,
        configs: list[BackendConfig],
        audit: AuditLog | None = None,
        capabilities: list[dict[str, Any]] | None = None,
        capability_provider: Callable[[Mapping[str, BackendRuntime]], list[dict[str, Any]]]
        | None = None,
    ) -> None:
        self.registry = Registry.from_configs(configs)
        self.audit = audit or AuditLog()
        self.supervisor = BackendSupervisor(self.audit)
        self._tool_index: dict[str, ToolRecord] = {}
        self._capabilities = list(capabilities or [])
        self._capability_provider = capability_provider
        self._lock = threading.RLock()
        self._seed_declared_tools()

    def list_backends(self) -> list[dict[str, Any]]:
        return self.backends()

    def backends(self) -> list[dict[str, Any]]:
        rows = []
        capability_index = self._capability_index()
        for backend_id, config in self.registry.backends.items():
            runtime = self.registry.runtimes[backend_id]
            self.supervisor.probe_health(config, runtime)
            capability = capability_index.get(backend_id, {})
            rows.append(
                {
                    "backend_id": backend_id,
                    "profile": config.profile,
                    "server": config.server,
                    "state": runtime.state.value,
                    "pid": runtime.pid,
                    "trust_tier": capability.get("trust_tier"),
                    "activation_level": capability.get("activation_level"),
                    "tool_count": self._tool_count_for_backend(backend_id),
                    "failure_reason": self._safe_reason(runtime.failure_reason),
                    "startup_ms": runtime.startup_ms,
                    "call_count": runtime.call_count,
                    "failure_count": runtime.failure_count,
                    "cooldown_until": runtime.cooldown_until,
                    "last_transition_at": runtime.last_transition_at,
                    "last_health_probe_at": runtime.last_health_probe_at,
                    "env_keys": sorted(config.env_allowlist),
                    "missing_env_keys": self._missing_env_keys(config),
                }
            )
        return rows

    def search_tools(self, query: str = "", limit: int = 10) -> list[dict[str, Any]]:
        limit = max(0, min(limit, 25))
        tokens = self._query_tokens(query)
        results: list[dict[str, Any]] = []
        with self._lock:
            tools = list(self._tool_index.values())
        for tool in tools:
            score = self._score_tool(tool, tokens)
            if tokens and score <= 0:
                continue
            results.append({**self._tool_summary(tool), "score": score})
        return sorted(results, key=lambda row: (-row["score"], row["tool_id"]))[:limit]

    def describe_tool(self, tool_id: str, load_if_missing: bool = True) -> dict[str, Any]:
        with self._lock:
            tool = self._tool_index.get(tool_id)
        if tool is not None and load_if_missing and not tool.input_schema:
            self.load_server(tool.backend_id)
            tool = self._find_loaded_tool(tool.backend_id, tool.name) or tool
        elif tool is None and load_if_missing:
            backend_id = self._backend_id_from_tool_id(tool_id)
            self.load_server(backend_id)
            tool = self._tool_index.get(tool_id)
            if tool is None:
                tool = self._find_loaded_tool(backend_id, self._tool_name_from_tool_id(tool_id))
        if tool is None:
            raise KeyError(f"unknown tool_id: {tool_id}")
        return {
            **self._tool_summary(tool),
            "input_schema": tool.input_schema,
            "schema_hash": tool.schema_hash,
            "loaded_from_backend": tool.source == ToolSource.LOADED,
            "last_seen": tool.last_seen,
        }

    def load_server(self, backend_id: str) -> dict[str, Any]:
        config = self.registry.get_backend(backend_id)
        runtime = self.registry.get_runtime(backend_id)
        tools = self.supervisor.ensure_loaded(config, runtime)
        self._index_tools(tools)
        self.audit.record(
            AuditEvent(
                kind="load",
                backend_id=backend_id,
                status=runtime.state.value.lower(),
                latency_ms=runtime.startup_ms,
                pid=runtime.pid,
            )
        )
        return {
            "backend_id": backend_id,
            "state": runtime.state.value,
            "tool_count": len(tools),
            "startup_ms": runtime.startup_ms,
            "pid": runtime.pid,
            "failure_count": runtime.failure_count,
            "cooldown_until": runtime.cooldown_until,
        }

    def load_tool(self, tool_id: str) -> dict[str, Any]:
        with self._lock:
            tool = self._tool_index.get(tool_id)
        backend_id = tool.backend_id if tool is not None else self._backend_id_from_tool_id(tool_id)
        self.load_server(backend_id)
        if tool is not None:
            loaded = self._find_loaded_tool(backend_id, tool.name)
            if loaded is not None:
                return self.describe_tool(loaded.tool_id, load_if_missing=False)
        return self.describe_tool(tool_id, load_if_missing=False)

    def call_tool(self, tool_id: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
        with self._lock:
            tool = self._tool_index.get(tool_id)
        if tool is None:
            backend_id = self._backend_id_from_tool_id(tool_id)
            self.load_server(backend_id)
            tool = self._tool_index.get(tool_id)
            if tool is None:
                tool = self._find_loaded_tool(backend_id, self._tool_name_from_tool_id(tool_id))
        if tool is None:
            raise KeyError(f"unknown tool_id: {tool_id}")
        config = self.registry.get_backend(tool.backend_id)
        runtime = self.registry.get_runtime(tool.backend_id)
        return self.supervisor.call_tool(config, runtime, tool, arguments or {})

    def healthz(self) -> dict[str, Any]:
        return {"ok": True, "session_id": self.audit.session_id, "ts": time.time()}

    def status(self) -> dict[str, Any]:
        capabilities = self.capabilities()
        tier_counts: dict[str, int] = {}
        for row in capabilities:
            tier = str(row.get("trust_tier", "unknown"))
            tier_counts[tier] = tier_counts.get(tier, 0) + 1
        state_counts = {
            state.value: sum(runtime.state == state for runtime in self.registry.runtimes.values())
            for state in BackendState
        }
        runtimes = self.registry.runtimes.values()
        failures = [
            self._safe_reason(runtime.failure_reason)
            for runtime in runtimes
            if runtime.failure_reason
        ]
        return {
            "router_status": "ok" if not failures else "warn",
            "schema_version": OBSERVABILITY_SCHEMA_VERSION,
            "capability_count": len(capabilities),
            "capability_tier_counts": tier_counts,
            "compiled_backend_count": len(self.registry.backends),
            "runtime_state_counts": state_counts,
            "hot_backend_count": state_counts[BackendState.HOT.value],
            "blocked_backend_count": state_counts[BackendState.BLOCKED.value],
            "failed_backend_count": state_counts[BackendState.FAILED.value],
            "backend_count": len(self.registry.backends),
            "hot_count": state_counts[BackendState.HOT.value],
            "blocked_count": state_counts[BackendState.BLOCKED.value],
            "failed_count": state_counts[BackendState.FAILED.value],
            "tool_count": len(self._tool_index),
            "last_error_summary": failures[-1] if failures else None,
            "ts": time.time(),
            **self.audit.stats(),
        }

    def tools(self) -> list[dict[str, Any]]:
        with self._lock:
            tools = list(self._tool_index.values())
        return [self._tool_summary(tool) for tool in tools]

    def capabilities(self) -> list[dict[str, Any]]:
        if self._capability_provider is not None:
            return self._capability_provider(self.registry.runtimes)
        return list(self._capabilities)

    def set_capabilities(self, capabilities: list[dict[str, Any]]) -> None:
        self._capabilities = list(capabilities)
        self._capability_provider = None

    def receipts_recent(self, limit: int = 20) -> list[dict]:
        return self.audit.recent(limit)

    def receipt(self, receipt_id: str) -> dict | None:
        return self.audit.get(receipt_id)

    def cleanup_idle(self) -> None:
        self.supervisor.cleanup_idle(self.registry.runtimes, self.registry.backends)

    def close(self) -> None:
        self.supervisor.cleanup_all()

    def _seed_declared_tools(self) -> None:
        for backend_id, config in self.registry.backends.items():
            tools = []
            for item in config.declared_tools:
                schema = item.get("inputSchema") or {}
                tools.append(
                    ToolRecord(
                        backend_id=backend_id,
                        profile=config.profile,
                        server=config.server,
                        name=str(item["name"]),
                        description=str(item.get("description", "")),
                        input_schema=schema,
                        schema_hash=schema_hash(schema),
                        risk=ToolRisk(str(item.get("risk", ToolRisk.UNKNOWN.value))),
                        requires_auth=bool(item.get("requiresAuth", bool(config.env_allowlist))),
                        source=ToolSource.DECLARED,
                    )
                )
            self._index_tools(tools)

    def _index_tools(self, tools: list[ToolRecord]) -> None:
        with self._lock:
            for tool in tools:
                config = self.registry.backends.get(tool.backend_id)
                if (
                    tool.source == ToolSource.LOADED
                    and config is not None
                    and not config.allow_unknown_tools
                    and tool.name not in config.allowed_tools
                ):
                    continue
                if tool.source == ToolSource.LOADED:
                    self._remove_declared_tool(tool.backend_id, tool.name)
                if tool.tool_id in self._tool_index and self._tool_index[tool.tool_id] != tool:
                    raise ValueError(f"canonical tool id collision: {tool.tool_id}")
                self._tool_index[tool.tool_id] = tool

    def _remove_declared_tool(self, backend_id: str, name: str) -> None:
        for tool_id, existing in list(self._tool_index.items()):
            if (
                existing.backend_id == backend_id
                and existing.name == name
                and existing.source == ToolSource.DECLARED
            ):
                del self._tool_index[tool_id]

    def _tool_summary(self, tool: ToolRecord) -> dict[str, Any]:
        runtime = self.registry.get_runtime(tool.backend_id)
        return {
            "tool_id": tool.tool_id,
            "display": tool.display,
            "backend_id": tool.backend_id,
            "profile": tool.profile,
            "server": tool.server,
            "name": tool.name,
            "description": tool.description,
            "state": runtime.state.value,
            "schema_cached": bool(tool.input_schema),
            "risk": tool.risk.value,
            "requires_auth": tool.requires_auth,
            "source": tool.source.value,
            "last_seen": tool.last_seen,
        }

    def _missing_env_keys(self, config: BackendConfig) -> list[str]:
        return sorted(key for key in config.required_env if key not in config.env)

    def _safe_reason(self, value: str | None) -> str | None:
        return redact_text(value)[:240] if value else None

    def _backend_id_from_tool_id(self, tool_id: str) -> str:
        left = tool_id.rsplit("@", 1)[0]
        parts = left.split("::")
        if len(parts) < 3:
            raise ValueError(f"invalid tool_id: {tool_id}")
        return "::".join(parts[:2])

    def _tool_name_from_tool_id(self, tool_id: str) -> str:
        left = tool_id.rsplit("@", 1)[0]
        parts = left.split("::")
        if len(parts) < 3 or not parts[2]:
            raise ValueError(f"invalid tool_id: {tool_id}")
        return parts[2]

    def _find_loaded_tool(self, backend_id: str, name: str) -> ToolRecord | None:
        with self._lock:
            tools = list(self._tool_index.values())
        for tool in tools:
            if (
                tool.backend_id == backend_id
                and tool.name == name
                and tool.source == ToolSource.LOADED
            ):
                return tool
        return None

    def _tool_count_for_backend(self, backend_id: str) -> int:
        with self._lock:
            return sum(tool.backend_id == backend_id for tool in self._tool_index.values())

    def _capability_index(self) -> dict[str, dict[str, Any]]:
        out: dict[str, dict[str, Any]] = {}
        for row in self.capabilities():
            backend_id = row.get("backend_id")
            if isinstance(backend_id, str) and backend_id not in out:
                out[backend_id] = row
        return out

    def _query_tokens(self, query: str) -> list[str]:
        normalized = query.lower().replace(".", " ").replace("::", " ")
        return [token for token in normalized.split() if token]

    def _score_tool(self, tool: ToolRecord, tokens: list[str]) -> int:
        if not tokens:
            return 1

        score = 0
        name = tool.name.lower()
        description = tool.description.lower()
        backend = tool.backend_id.lower()
        profile = tool.profile.lower()

        for token in tokens:
            if token == name:
                score += 100
            elif token in name:
                score += 70
            if token in description:
                score += 20
            if token in backend or token in profile:
                score += 10
        return score
