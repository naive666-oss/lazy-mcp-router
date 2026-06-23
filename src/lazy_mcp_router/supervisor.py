from __future__ import annotations

import os
import signal
import subprocess
import threading
from contextlib import suppress
from time import monotonic
from typing import Any

from lazy_mcp_router.audit import AuditLog
from lazy_mcp_router.models import (
    AuditEvent,
    BackendConfig,
    BackendProtocol,
    BackendRuntime,
    BackendState,
    ToolRecord,
    ToolRisk,
    ToolSource,
)
from lazy_mcp_router.policy import PolicyGate
from lazy_mcp_router.protocol import ProtocolError, ProtocolTimeout, send_notification, send_request
from lazy_mcp_router.redaction import redact
from lazy_mcp_router.schema import schema_hash


class BackendSupervisor:
    def __init__(self, audit: AuditLog, policy: PolicyGate | None = None) -> None:
        self.audit = audit
        self.policy = policy or PolicyGate()
        self._processes: dict[str, subprocess.Popen[str]] = {}
        self._locks: dict[str, threading.RLock] = {}
        self._tools_by_backend: dict[str, list[ToolRecord]] = {}
        self._request_ids: dict[str, int] = {}

    def cached_tools(self, backend_id: str) -> list[ToolRecord]:
        return list(self._tools_by_backend.get(backend_id, []))

    def is_alive(self, backend_id: str) -> bool:
        process = self._processes.get(backend_id)
        return bool(process and process.poll() is None)

    def ensure_loaded(self, backend: BackendConfig, runtime: BackendRuntime) -> list[ToolRecord]:
        lock = self._locks.setdefault(backend.backend_id, threading.RLock())
        with lock:
            self.probe_health(backend, runtime)
            if self._cooldown_active(backend, runtime):
                self._record_cooldown(backend, runtime)
                raise PermissionError("cooldown active after backend failure")
            if runtime.state == BackendState.HOT and self.is_alive(backend.backend_id):
                self.audit.record(
                    AuditEvent(
                        kind="load",
                        backend_id=backend.backend_id,
                        status="cached",
                        latency_ms=0,
                        pid=runtime.pid,
                    )
                )
                return self.cached_tools(backend.backend_id)
            return self._start_backend(backend, runtime)

    def call_tool(
        self,
        backend: BackendConfig,
        runtime: BackendRuntime,
        tool: ToolRecord,
        arguments: dict[str, Any],
    ) -> dict[str, Any]:
        lock = self._locks.setdefault(backend.backend_id, threading.RLock())
        with lock:
            policy = self.policy.can_call(backend, tool)
            self.audit.record(
                AuditEvent(
                    kind="policy",
                    backend_id=backend.backend_id,
                    tool_id=tool.tool_id,
                    risk=tool.risk.value,
                    schema_hash=tool.schema_hash,
                    status="allow" if policy.allowed else "denied",
                    policy_decision=policy.decision.value,
                    policy_reason=policy.reason,
                )
            )
            if not policy.allowed:
                raise PermissionError(policy.reason)

            self.ensure_loaded(backend, runtime)
            process = self._processes[backend.backend_id]
            start = monotonic()
            try:
                payload = self._send_request(
                    backend,
                    process,
                    "tools/call",
                    {"name": tool.name, "arguments": arguments},
                    backend.call_timeout_s,
                )
            except (ProtocolTimeout, ProtocolError) as exc:
                latency_ms = int((monotonic() - start) * 1000)
                self._mark_failed(backend, runtime, f"call failed: {exc}")
                self.audit.record(
                    AuditEvent(
                        kind="call",
                        backend_id=backend.backend_id,
                        tool_id=tool.tool_id,
                        risk=tool.risk.value,
                        schema_hash=tool.schema_hash,
                        status="failed",
                        failure_reason=runtime.failure_reason,
                        latency_ms=latency_ms,
                        pid=runtime.pid,
                    )
                )
                self.stop(backend.backend_id, reason="call_failed")
                runtime.pid = None
                raise

            latency_ms = int((monotonic() - start) * 1000)
            runtime.call_count += 1
            runtime.last_used_at = monotonic()
            raw_result = payload.get("result", payload)
            result = redact(raw_result)
            self.audit.record(
                AuditEvent(
                    kind="call",
                    backend_id=backend.backend_id,
                    tool_id=tool.tool_id,
                    risk=tool.risk.value,
                    schema_hash=tool.schema_hash,
                    status="ok",
                    latency_ms=latency_ms,
                    pid=runtime.pid,
                    detail={"input": arguments, "output": raw_result},
                )
            )
            return {"result": result, "latency_ms": latency_ms}

    def stop(self, backend_id: str, *, reason: str = "manual") -> None:
        process = self._processes.pop(backend_id, None)
        if not process:
            return
        if process.poll() is not None:
            return
        try:
            os.killpg(process.pid, signal.SIGTERM)
            process.wait(timeout=1)
        except (ProcessLookupError, subprocess.TimeoutExpired):
            with suppress(ProcessLookupError):
                os.killpg(process.pid, signal.SIGKILL)
            process.wait(timeout=1)
        self.audit.record(
            AuditEvent(
                kind="cleanup",
                backend_id=backend_id,
                status="ok",
                pid=process.pid,
                failure_reason=reason,
            )
        )

    def cleanup_idle(
        self,
        runtimes: dict[str, BackendRuntime],
        configs: dict[str, BackendConfig],
    ) -> None:
        now = monotonic()
        for backend_id, runtime in runtimes.items():
            if runtime.state != BackendState.HOT or runtime.last_used_at is None:
                continue
            if now - runtime.last_used_at >= configs[backend_id].idle_ttl_s:
                lock = self._locks.setdefault(backend_id, threading.RLock())
                with lock:
                    if runtime.state != BackendState.HOT or runtime.last_used_at is None:
                        continue
                    if now - runtime.last_used_at < configs[backend_id].idle_ttl_s:
                        continue
                    self.stop(backend_id, reason="idle")
                    self._transition(configs[backend_id], runtime, BackendState.COLD, reason="idle")
                runtime.pid = None

    def probe_health(self, backend: BackendConfig, runtime: BackendRuntime) -> None:
        runtime.last_health_probe_at = monotonic()
        process = self._processes.get(backend.backend_id)
        if runtime.state != BackendState.HOT or process is None:
            return
        exit_code = process.poll()
        if exit_code is None:
            self.audit.record(
                AuditEvent(
                    kind="health",
                    backend_id=backend.backend_id,
                    status="ok",
                    pid=runtime.pid,
                )
            )
            return
        self._processes.pop(backend.backend_id, None)
        self._mark_failed(backend, runtime, f"backend process exited: {exit_code}")
        runtime.pid = None
        self.audit.record(
            AuditEvent(
                kind="health",
                backend_id=backend.backend_id,
                status="failed",
                failure_reason=runtime.failure_reason,
            )
        )

    def cleanup_all(self) -> None:
        for backend_id in list(self._processes):
            self.stop(backend_id, reason="shutdown")

    def _start_backend(self, backend: BackendConfig, runtime: BackendRuntime) -> list[ToolRecord]:
        policy = self.policy.can_start(backend)
        self.audit.record(
            AuditEvent(
                kind="policy",
                backend_id=backend.backend_id,
                status="allow" if policy.allowed else "denied",
                policy_decision=policy.decision.value,
                policy_reason=policy.reason,
                redacted_fields=list(policy.missing_env_keys),
            )
        )
        if not policy.allowed:
            state = BackendState.BLOCKED if policy.missing_env_keys else BackendState.DISABLED
            self._transition(backend, runtime, state, reason=policy.reason)
            runtime.failure_reason = policy.reason
            self.audit.record(
                AuditEvent(
                    kind="blocked" if state == BackendState.BLOCKED else "disabled",
                    backend_id=backend.backend_id,
                    status="denied",
                    failure_reason=policy.reason,
                    redacted_fields=list(policy.missing_env_keys),
                )
            )
            raise PermissionError(policy.reason)

        self._transition(backend, runtime, BackendState.STARTING, reason="startup_requested")
        runtime.failure_reason = None
        start = monotonic()
        env = self._build_env(backend)
        try:
            process = subprocess.Popen(
                backend.command,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env=env,
                start_new_session=True,
            )
        except (FileNotFoundError, OSError) as exc:
            self._mark_failed(
                backend,
                runtime,
                f"startup failed: process launch failed: {type(exc).__name__}",
            )
            runtime.pid = None
            runtime.startup_ms = int((monotonic() - start) * 1000)
            self.audit.record(
                AuditEvent(
                    kind="startup",
                    backend_id=backend.backend_id,
                    status="failed",
                    failure_reason=runtime.failure_reason,
                    latency_ms=runtime.startup_ms,
                )
            )
            raise
        self._processes[backend.backend_id] = process
        runtime.pid = process.pid
        try:
            self._send_request(
                backend,
                process,
                "initialize",
                self._initialize_params(backend),
                backend.startup_timeout_s,
            )
            send_notification(
                process,
                "notifications/initialized",
                {},
                protocol=backend.protocol,
            )
            tools_payload = self._send_request(
                backend,
                process,
                "tools/list",
                {},
                backend.startup_timeout_s,
            )
            records = self._records_from_payload(backend, tools_payload)
        except (KeyError, ValueError) as exc:
            protocol_exc = ProtocolError(f"invalid tools/list payload: {type(exc).__name__}")
            self._record_startup_failure(backend, runtime, start, process, protocol_exc)
            self.stop(backend.backend_id, reason="startup_failed")
            runtime.pid = None
            raise protocol_exc from exc
        except (BrokenPipeError, OSError, ProtocolTimeout, ProtocolError) as exc:
            self._record_startup_failure(backend, runtime, start, process, exc)
            self.stop(backend.backend_id, reason="startup_failed")
            runtime.pid = None
            raise

        self._transition(backend, runtime, BackendState.HOT, reason="startup_ok")
        runtime.startup_ms = int((monotonic() - start) * 1000)
        runtime.last_used_at = monotonic()
        self._tools_by_backend[backend.backend_id] = records
        self.audit.record(
            AuditEvent(
                kind="startup",
                backend_id=backend.backend_id,
                status="ok",
                latency_ms=runtime.startup_ms,
                pid=runtime.pid,
            )
        )
        for record in records:
            self.audit.record(
                AuditEvent(
                    kind="schema",
                    backend_id=backend.backend_id,
                    tool_id=record.tool_id,
                    risk=record.risk.value,
                    status="ok",
                    schema_hash=record.schema_hash,
                )
            )
        return records

    def _record_startup_failure(
        self,
        backend: BackendConfig,
        runtime: BackendRuntime,
        start: float,
        process: subprocess.Popen[str],
        exc: Exception,
    ) -> None:
        self._mark_failed(backend, runtime, f"startup failed: {exc}")
        runtime.startup_ms = int((monotonic() - start) * 1000)
        self.audit.record(
            AuditEvent(
                kind="startup",
                backend_id=backend.backend_id,
                status="failed",
                failure_reason=runtime.failure_reason,
                latency_ms=runtime.startup_ms,
                pid=runtime.pid,
            )
        )

    def _transition(
        self,
        backend: BackendConfig,
        runtime: BackendRuntime,
        state: BackendState,
        *,
        reason: str,
    ) -> None:
        previous = runtime.state
        runtime.state = state
        runtime.last_transition_at = monotonic()
        if previous == state:
            return
        self.audit.record(
            AuditEvent(
                kind="state_transition",
                backend_id=backend.backend_id,
                status=state.value,
                failure_reason=reason,
                detail={"from": previous.value, "to": state.value},
                pid=runtime.pid,
            )
        )

    def _mark_failed(self, backend: BackendConfig, runtime: BackendRuntime, reason: str) -> None:
        runtime.failure_count += 1
        runtime.failure_reason = reason
        runtime.cooldown_until = monotonic() + max(0.0, backend.failure_cooldown_s)
        self._transition(backend, runtime, BackendState.FAILED, reason=reason)

    def _cooldown_active(self, backend: BackendConfig, runtime: BackendRuntime) -> bool:
        if runtime.state != BackendState.FAILED or runtime.cooldown_until is None:
            return False
        return monotonic() < runtime.cooldown_until and backend.failure_cooldown_s > 0

    def _record_cooldown(self, backend: BackendConfig, runtime: BackendRuntime) -> None:
        remaining_ms = 0
        if runtime.cooldown_until is not None:
            remaining_ms = max(0, int((runtime.cooldown_until - monotonic()) * 1000))
        self.audit.record(
            AuditEvent(
                kind="cooldown",
                backend_id=backend.backend_id,
                status="active",
                failure_reason=runtime.failure_reason,
                latency_ms=remaining_ms,
                pid=runtime.pid,
            )
        )

    def _build_env(self, backend: BackendConfig) -> dict[str, str]:
        env = {"PATH": os.environ.get("PATH", "")}
        for key in backend.env_allowlist:
            if key in backend.env:
                env[key] = backend.env[key]
        return env

    def _send_request(
        self,
        backend: BackendConfig,
        process: subprocess.Popen[str],
        method: str,
        params: dict[str, Any],
        timeout_s: float,
    ) -> dict[str, Any]:
        request_id = self._request_ids.get(backend.backend_id, 0) + 1
        self._request_ids[backend.backend_id] = request_id
        return send_request(
            process,
            method,
            params,
            timeout_s,
            protocol=backend.protocol,
            request_id=request_id,
        )

    def _initialize_params(self, backend: BackendConfig) -> dict[str, Any]:
        if backend.protocol != BackendProtocol.MCP_STDIO:
            return {}
        return {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {
                "name": "lazy-mcp-router",
                "version": "0.1.0",
            },
        }

    def _records_from_payload(
        self,
        backend: BackendConfig,
        payload: dict[str, Any],
    ) -> list[ToolRecord]:
        records = []
        seen_names: set[str] = set()
        for item in payload.get("tools", []):
            name = str(item["name"])
            if name in seen_names:
                raise ProtocolError(f"duplicate tool in backend: {name}")
            seen_names.add(name)
            if (
                backend.allowed_tools
                and not backend.allow_unknown_tools
                and name not in backend.allowed_tools
            ):
                continue
            schema = item.get("inputSchema") or {}
            records.append(
                ToolRecord(
                    backend_id=backend.backend_id,
                    profile=backend.profile,
                    server=backend.server,
                    name=name,
                    description=str(item.get("description", "")),
                    input_schema=schema,
                    schema_hash=schema_hash(schema),
                    risk=self._loaded_risk(backend, name, item),
                    requires_auth=self._loaded_requires_auth(backend, name, item),
                    source=ToolSource.LOADED,
                )
            )
        return records

    def _declared_tool(self, backend: BackendConfig, name: str) -> dict[str, Any]:
        for item in backend.declared_tools:
            if item.get("name") == name:
                return item
        return {}

    def _loaded_risk(self, backend: BackendConfig, name: str, item: dict[str, Any]) -> ToolRisk:
        declared = self._declared_tool(backend, name)
        raw = item.get("risk", declared.get("risk", ToolRisk.UNKNOWN.value))
        return ToolRisk(str(raw))

    def _loaded_requires_auth(
        self,
        backend: BackendConfig,
        name: str,
        item: dict[str, Any],
    ) -> bool:
        declared = self._declared_tool(backend, name)
        return bool(
            item.get("requiresAuth", declared.get("requiresAuth", bool(backend.env_allowlist)))
        )

    def _safe_stderr(self, process: subprocess.Popen[str]) -> str:
        if process.stderr is None or process.poll() is None:
            return ""
        return str(redact(process.stderr.read()))
