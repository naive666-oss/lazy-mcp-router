from __future__ import annotations

import threading
import time
from dataclasses import dataclass
from typing import Any

from lazy_mcp_router.redaction import redact
from lazy_mcp_router.router import LazyMcpRouter

CONTROL_SCHEMA_VERSION = "step5.v1"


@dataclass(frozen=True)
class ControlCommand:
    name: str
    payload: dict[str, Any]


@dataclass(frozen=True)
class ControlResult:
    command: str
    ok: bool
    result: Any = None
    error: dict[str, str] | None = None
    receipt_id: str | None = None
    ts: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": CONTROL_SCHEMA_VERSION,
            "ok": self.ok,
            "command": self.command,
            "result": redact(self.result),
            "error": redact(self.error),
            "receipt_id": self.receipt_id,
            "ts": self.ts,
        }


class ControlPlane:
    def __init__(self, router: LazyMcpRouter) -> None:
        self.router = router
        self._lock = threading.RLock()

    def execute(self, command: str, payload: dict[str, Any] | None = None) -> ControlResult:
        with self._lock:
            request = ControlCommand(name=str(command), payload=payload or {})
            before_receipt = self._latest_receipt_id()
            try:
                result = self._dispatch(request)
            except PermissionError as exc:
                return self._error(request.name, "permission_denied", str(exc))
            except KeyError as exc:
                return self._error(request.name, "not_found", _safe_exception_message(exc))
            except ValueError as exc:
                return self._error(request.name, "invalid_request", _safe_exception_message(exc))
            except Exception as exc:
                return self._error(request.name, "control_error", type(exc).__name__)

            return ControlResult(
                command=request.name,
                ok=True,
                result=result,
                receipt_id=self._new_receipt_id(before_receipt),
                ts=time.time(),
            )

    def _dispatch(self, command: ControlCommand) -> Any:
        payload = command.payload
        if command.name == "status":
            return self.router.status()
        if command.name == "capabilities":
            return {"items": self.router.capabilities()}
        if command.name in {"list_backends", "backends"}:
            return {"items": self.router.list_backends()}
        if command.name == "search_tools":
            return {
                "items": self.router.search_tools(
                    query=str(payload.get("query", "")),
                    limit=int(payload.get("limit", 10)),
                )
            }
        if command.name == "describe_tool":
            tool_id = _required_str(payload, "tool_id")
            load_if_missing = bool(payload.get("load_if_missing", True))
            return self.router.describe_tool(tool_id, load_if_missing=load_if_missing)
        if command.name == "load_server":
            return self.router.load_server(_required_str(payload, "backend_id"))
        if command.name == "load_tool":
            return self.router.load_tool(_required_str(payload, "tool_id"))
        if command.name == "call_tool":
            tool_id = _required_str(payload, "tool_id")
            arguments = payload.get("arguments") or {}
            if not isinstance(arguments, dict):
                raise ValueError("arguments must be an object")
            return self.router.call_tool(tool_id, arguments)
        raise ValueError("unknown_command")

    def _error(self, command: str, code: str, message: str) -> ControlResult:
        if message == "unknown_command":
            code = "unknown_command"
            message = "unknown command"
        return ControlResult(
            command=command,
            ok=False,
            error={"code": code, "message": message},
            receipt_id=self._latest_receipt_id(),
            ts=time.time(),
        )

    def _latest_receipt_id(self) -> str | None:
        recent = self.router.receipts_recent(1)
        if not recent:
            return None
        return recent[-1].get("receipt_id")

    def _new_receipt_id(self, before_receipt: str | None) -> str | None:
        current = self._latest_receipt_id()
        if current == before_receipt:
            return None
        return current


def _required_str(payload: dict[str, Any], key: str) -> str:
    value = payload.get(key)
    if not isinstance(value, str) or not value:
        raise ValueError(f"missing required field: {key}")
    return value


def _safe_exception_message(exc: Exception) -> str:
    text = str(exc)
    if not text:
        return type(exc).__name__
    return text[:240]
