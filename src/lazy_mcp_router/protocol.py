from __future__ import annotations

import json
import selectors
import subprocess
from time import monotonic
from typing import Any

from lazy_mcp_router.models import BackendProtocol


class ProtocolTimeout(Exception):
    pass


class ProtocolError(Exception):
    pass


def read_json_line(process: subprocess.Popen[str], timeout_s: float) -> dict[str, Any]:
    if process.stdout is None:
        raise ProtocolError("process stdout is not available")

    selector = selectors.DefaultSelector()
    selector.register(process.stdout, selectors.EVENT_READ)
    try:
        events = selector.select(timeout_s)
        if not events:
            raise ProtocolTimeout("timed out waiting for backend response")
        line = process.stdout.readline()
    finally:
        selector.close()

    if not line:
        raise ProtocolError("backend closed stdout")
    try:
        payload = json.loads(line)
    except json.JSONDecodeError as exc:
        raise ProtocolError(f"invalid backend json: {exc}") from exc
    if payload.get("error"):
        raise ProtocolError(str(payload["error"]))
    return payload


def read_json_rpc_response(
    process: subprocess.Popen[str],
    request_id: int,
    timeout_s: float,
) -> dict[str, Any]:
    deadline = monotonic() + timeout_s
    while True:
        remaining = deadline - monotonic()
        if remaining <= 0:
            raise ProtocolTimeout("timed out waiting for backend response")
        payload = read_json_line(process, remaining)
        if payload.get("id") != request_id:
            continue
        if payload.get("error"):
            raise ProtocolError(str(payload["error"]))
        result = payload.get("result")
        if not isinstance(result, dict):
            raise ProtocolError("json-rpc response result is not an object")
        return result


def send_request(
    process: subprocess.Popen[str],
    method: str,
    params: dict[str, Any] | None,
    timeout_s: float,
    *,
    protocol: BackendProtocol = BackendProtocol.SIMPLE_STDIO,
    request_id: int = 1,
) -> dict[str, Any]:
    if process.stdin is None:
        raise ProtocolError("process stdin is not available")
    if protocol == BackendProtocol.MCP_STDIO:
        payload = {
            "jsonrpc": "2.0",
            "id": request_id,
            "method": method,
            "params": params or {},
        }
        process.stdin.write(json.dumps(payload) + "\n")
        process.stdin.flush()
        return read_json_rpc_response(process, request_id, timeout_s)

    process.stdin.write(json.dumps({"method": method, "params": params or {}}) + "\n")
    process.stdin.flush()
    return read_json_line(process, timeout_s)


def send_notification(
    process: subprocess.Popen[str],
    method: str,
    params: dict[str, Any] | None,
    *,
    protocol: BackendProtocol,
) -> None:
    if protocol != BackendProtocol.MCP_STDIO:
        return
    if process.stdin is None:
        raise ProtocolError("process stdin is not available")
    payload = {"jsonrpc": "2.0", "method": method, "params": params or {}}
    process.stdin.write(json.dumps(payload) + "\n")
    process.stdin.flush()
