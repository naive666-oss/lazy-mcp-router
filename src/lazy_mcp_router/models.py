from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from time import time
from typing import Any


class BackendState(StrEnum):
    COLD = "COLD"
    STARTING = "STARTING"
    HOT = "HOT"
    FAILED = "FAILED"
    DISABLED = "DISABLED"
    BLOCKED = "BLOCKED"


class BackendProtocol(StrEnum):
    SIMPLE_STDIO = "simple_stdio"
    MCP_STDIO = "mcp_stdio"


class PolicyDecision(StrEnum):
    ALLOW = "ALLOW"
    DENY = "DENY"


class ToolRisk(StrEnum):
    READ = "read"
    WRITE = "write"
    UNKNOWN = "unknown"


class ToolSource(StrEnum):
    DECLARED = "declared"
    LOADED = "loaded"


@dataclass(frozen=True)
class BackendConfig:
    profile: str
    server: str
    command: list[str]
    protocol: BackendProtocol = BackendProtocol.SIMPLE_STDIO
    enabled: bool = True
    allowed_tools: set[str] = field(default_factory=set)
    allow_unknown_tools: bool = False
    allow_write_tools: bool = False
    env: dict[str, str] = field(default_factory=dict)
    env_allowlist: set[str] = field(default_factory=set)
    required_env: set[str] = field(default_factory=set)
    declared_tools: list[dict[str, Any]] = field(default_factory=list)
    startup_timeout_s: float = 3.0
    call_timeout_s: float = 3.0
    failure_cooldown_s: float = 1.0
    idle_ttl_s: float = 5.0

    @property
    def backend_id(self) -> str:
        return f"{self.profile}::{self.server}"


@dataclass
class BackendRuntime:
    state: BackendState = BackendState.COLD
    failure_reason: str | None = None
    pid: int | None = None
    last_used_at: float | None = None
    startup_ms: int | None = None
    call_count: int = 0
    cooldown_until: float | None = None
    last_transition_at: float | None = field(default_factory=time)
    last_health_probe_at: float | None = None
    failure_count: int = 0


@dataclass(frozen=True)
class ToolRecord:
    backend_id: str
    profile: str
    server: str
    name: str
    description: str
    input_schema: dict[str, Any]
    schema_hash: str
    risk: ToolRisk = ToolRisk.UNKNOWN
    requires_auth: bool = False
    source: ToolSource = ToolSource.DECLARED
    last_seen: float = field(default_factory=time)

    @property
    def tool_id(self) -> str:
        return f"{self.backend_id}::{self.name}@{self.schema_hash}"

    @property
    def display(self) -> str:
        return f"{self.server}.{self.name}"


@dataclass(frozen=True)
class AuditEvent:
    kind: str
    backend_id: str
    status: str
    receipt_id: str | None = None
    session_id: str | None = None
    tool_id: str | None = None
    risk: str | None = None
    policy_decision: str | None = None
    policy_reason: str | None = None
    schema_hash: str | None = None
    input_hash: str | None = None
    output_hash: str | None = None
    redaction_status: str = "clean"
    redaction_rules: list[str] = field(default_factory=list)
    redacted_fields: list[str] = field(default_factory=list)
    failure_reason: str | None = None
    latency_ms: int | None = None
    pid: int | None = None
    detail: dict[str, Any] = field(default_factory=dict)
    ts: float = field(default_factory=time)
