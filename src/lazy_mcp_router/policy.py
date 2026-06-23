from __future__ import annotations

from dataclasses import dataclass

from lazy_mcp_router.models import BackendConfig, PolicyDecision, ToolRecord, ToolRisk


@dataclass(frozen=True)
class PolicyResult:
    decision: PolicyDecision
    reason: str
    missing_env_keys: tuple[str, ...] = ()

    @property
    def allowed(self) -> bool:
        return self.decision == PolicyDecision.ALLOW


class PolicyGate:
    def can_start(self, backend: BackendConfig) -> PolicyResult:
        if not backend.enabled:
            return PolicyResult(PolicyDecision.DENY, "backend disabled")
        missing = tuple(sorted(key for key in backend.required_env if key not in backend.env))
        if missing:
            return PolicyResult(
                PolicyDecision.DENY,
                "missing required env",
                missing_env_keys=missing,
            )
        return PolicyResult(PolicyDecision.ALLOW, "backend enabled")

    def can_call(self, backend: BackendConfig, tool: ToolRecord) -> PolicyResult:
        start = self.can_start(backend)
        if not start.allowed:
            return start
        if not backend.allowed_tools:
            return PolicyResult(PolicyDecision.DENY, "backend has no allowed tools")
        if tool.name not in backend.allowed_tools:
            return PolicyResult(PolicyDecision.DENY, f"tool not allowlisted: {tool.name}")
        if tool.risk == ToolRisk.WRITE and not backend.allow_write_tools:
            return PolicyResult(PolicyDecision.DENY, "write-risk tool requires allow_write_tools")
        if tool.risk == ToolRisk.UNKNOWN and not backend.allow_unknown_tools:
            return PolicyResult(
                PolicyDecision.DENY,
                "unknown-risk tool requires allow_unknown_tools",
            )
        return PolicyResult(PolicyDecision.ALLOW, f"{tool.risk.value} tool allowlisted")
