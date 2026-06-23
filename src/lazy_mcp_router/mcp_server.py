from __future__ import annotations

import argparse
import json
import os
import secrets
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any, TextIO
from urllib.error import HTTPError, URLError
from urllib.parse import urljoin
from urllib.request import Request, urlopen

from lazy_mcp_router.activation import build_router_from_activation_manifest
from lazy_mcp_router.backend_compiler import MappingEnvResolver
from lazy_mcp_router.control import ControlPlane
from lazy_mcp_router.router import LazyMcpRouter
from lazy_mcp_router.router_factory import build_router_from_codex

RouterFactory = Callable[..., LazyMcpRouter]

SERVER_INFO = {"name": "lazy-mcp-router", "version": "0.1.0"}
PROTOCOL_VERSION = "2024-11-05"


TOOLS: tuple[dict[str, Any], ...] = (
    {
        "name": "list_backends",
        "description": "List lazy MCP router runtime backends without starting them.",
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
    },
    {
        "name": "search_tools",
        "description": "Search declared and loaded router tools without starting cold backends.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "default": ""},
                "limit": {"type": "integer", "minimum": 0, "maximum": 25, "default": 10},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "load_tool",
        "description": "Load the backend that owns a tool and return its safe tool detail.",
        "inputSchema": {
            "type": "object",
            "properties": {"tool_id": {"type": "string", "minLength": 1}},
            "required": ["tool_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "call_tool",
        "description": (
            "Call a router tool through lazy lifecycle, policy, timeout, and audit gates."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "tool_id": {"type": "string", "minLength": 1},
                "arguments": {"type": "object", "default": {}},
            },
            "required": ["tool_id"],
            "additionalProperties": False,
        },
    },
)


class McpStdioServer:
    def __init__(
        self,
        router: LazyMcpRouter | None = None,
        *,
        control: Any | None = None,
        caller: str = "codex-mcp",
        caller_session_id: str | None = None,
    ) -> None:
        if router is None and control is None:
            raise ValueError("router or control is required")
        self.router = router
        self.control = control or ControlPlane(router)
        self.caller = caller
        self.caller_session_id = caller_session_id or f"mcp_proxy_{secrets.token_hex(4)}"

    def serve(self, input_stream: TextIO, output_stream: TextIO) -> int:
        try:
            for line in input_stream:
                text = line.strip()
                if not text:
                    continue
                self._handle_line(text, output_stream)
        finally:
            if self.router is not None:
                self.router.close()
        return 0

    def _handle_line(self, text: str, output_stream: TextIO) -> None:
        try:
            request = json.loads(text)
        except json.JSONDecodeError:
            self._write(
                output_stream,
                _error_response(None, -32700, "Parse error"),
            )
            return

        if not isinstance(request, dict):
            self._write(output_stream, _error_response(None, -32600, "Invalid Request"))
            return

        request_id = request.get("id")
        method = request.get("method")
        if request_id is None:
            return
        if not isinstance(method, str):
            self._write(output_stream, _error_response(request_id, -32600, "Invalid Request"))
            return

        if method == "initialize":
            self._write(output_stream, _result_response(request_id, self._initialize_result()))
            return
        if method == "ping":
            self._write(output_stream, _result_response(request_id, {}))
            return
        if method == "tools/list":
            self._write(output_stream, _result_response(request_id, {"tools": list(TOOLS)}))
            return
        if method == "tools/call":
            self._write(output_stream, _result_response(request_id, self._call_tool(request)))
            return
        self._write(output_stream, _error_response(request_id, -32601, "Method not found"))

    def _initialize_result(self) -> dict[str, Any]:
        return {
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": SERVER_INFO,
        }

    def _call_tool(self, request: dict[str, Any]) -> dict[str, Any]:
        params = request.get("params") if isinstance(request.get("params"), dict) else {}
        name = params.get("name")
        arguments = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
        if not isinstance(name, str):
            return _tool_error("tools/call", "invalid_request", "tool name is required")
        if name not in {tool["name"] for tool in TOOLS}:
            return _tool_error(name, "not_found", "unknown router tool")

        command, payload = self._control_command(name, arguments)
        envelope = _control_envelope(
            self.control.execute(command, self._with_caller_metadata(payload, request.get("id")))
        )
        return _tool_result(envelope, is_error=not envelope["ok"])

    def _control_command(self, name: str, arguments: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        if name == "list_backends":
            return "list_backends", {}
        if name == "search_tools":
            return "search_tools", {
                "query": str(arguments.get("query", "")),
                "limit": _safe_int(arguments.get("limit"), 10),
            }
        if name == "load_tool":
            return "load_tool", {"tool_id": arguments.get("tool_id")}
        if name == "call_tool":
            call_arguments = arguments.get("arguments") or {}
            if not isinstance(call_arguments, dict):
                call_arguments = {}
            return "call_tool", {"tool_id": arguments.get("tool_id"), "arguments": call_arguments}
        return name, arguments

    def _with_caller_metadata(
        self,
        payload: dict[str, Any],
        request_id: Any,
    ) -> dict[str, Any]:
        return {
            **payload,
            "caller": self.caller,
            "caller_session_id": self.caller_session_id,
            "caller_request_id": str(request_id),
        }

    def _write(self, output_stream: TextIO, payload: dict[str, Any]) -> None:
        output_stream.write(json.dumps(payload, ensure_ascii=False, separators=(",", ":")) + "\n")
        output_stream.flush()


def run_mcp_stdio_server(
    router: LazyMcpRouter | None,
    *,
    control: Any | None = None,
    caller: str = "codex-mcp",
    caller_session_id: str | None = None,
    input_stream: TextIO | None = None,
    output_stream: TextIO | None = None,
) -> int:
    return McpStdioServer(
        router,
        control=control,
        caller=caller,
        caller_session_id=caller_session_id,
    ).serve(input_stream or sys.stdin, output_stream or sys.stdout)


class HttpControlClient:
    def __init__(
        self,
        base_url: str,
        *,
        token: str | None = None,
        timeout_s: float = 10.0,
    ) -> None:
        self.base_url = base_url.rstrip("/") + "/"
        self.token = token
        self.timeout_s = timeout_s

    def execute(self, command: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        body = json.dumps(payload or {}, ensure_ascii=False).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        request = Request(
            urljoin(self.base_url, f"control/{command}"),
            data=body,
            method="POST",
            headers=headers,
        )
        try:
            with urlopen(request, timeout=self.timeout_s) as response:
                data = json.loads(response.read().decode("utf-8"))
        except TimeoutError:
            return _safe_control_error(command, "timeout", "HTTP control timeout")
        except HTTPError as exc:
            return _safe_control_error(command, "http_error", f"HTTP {exc.code}")
        except URLError:
            return _safe_control_error(command, "http_error", "HTTP control unavailable")
        except (UnicodeDecodeError, json.JSONDecodeError):
            return _safe_control_error(
                command,
                "invalid_json",
                "HTTP control returned invalid JSON",
            )
        if not isinstance(data, dict):
            return _safe_control_error(command, "invalid_json", "HTTP control returned non-object")
        return data


def main(
    argv: list[str] | None = None,
    *,
    router_factory: RouterFactory = build_router_from_codex,
    input_stream: TextIO | None = None,
    output_stream: TextIO | None = None,
) -> int:
    args = _parser().parse_args(argv)
    if args.proxy_url:
        token = os.environ.get(args.proxy_token_env) if args.proxy_token_env else None
        control = HttpControlClient(args.proxy_url, token=token, timeout_s=args.proxy_timeout_s)
        return run_mcp_stdio_server(
            None,
            control=control,
            caller=args.caller,
            input_stream=input_stream,
            output_stream=output_stream,
        )
    if args.manifest:
        manifest_kwargs = {"npx_available": True if args.no_npx_check else None}
        if args.config:
            manifest_kwargs["config_path"] = Path(args.config)
        router = build_router_from_activation_manifest(
            Path(args.manifest),
            **manifest_kwargs,
        )
    else:
        router = router_factory(
            codex_dir=Path(args.codex_dir) if args.codex_dir else None,
            config_path=Path(args.config) if args.config else None,
            env_resolver=MappingEnvResolver(_env_values(args.env)),
            npx_available=True if args.no_npx_check else None,
        )
    return run_mcp_stdio_server(router, input_stream=input_stream, output_stream=output_stream)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="lazy-mcp-router-mcp")
    parser.add_argument("--manifest")
    parser.add_argument("--codex-dir")
    parser.add_argument("--config")
    parser.add_argument("--no-npx-check", action="store_true")
    parser.add_argument("--env", action="append", default=[])
    parser.add_argument("--proxy-url")
    parser.add_argument("--proxy-token-env")
    parser.add_argument("--proxy-timeout-s", type=float, default=10.0)
    parser.add_argument("--caller", default="codex-mcp")
    return parser


def _tool_result(envelope: dict[str, Any], *, is_error: bool = False) -> dict[str, Any]:
    text = json.dumps(envelope, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return {
        "content": [{"type": "text", "text": text}],
        "structuredContent": envelope,
        "isError": is_error,
    }


def _tool_error(command: str, code: str, message: str) -> dict[str, Any]:
    return _tool_result(
        {
            "schema_version": "step5.v1",
            "ok": False,
            "command": command,
            "result": None,
            "error": {"code": code, "message": message},
            "receipt_id": None,
            "ts": 0.0,
        },
        is_error=True,
    )


def _control_envelope(result: Any) -> dict[str, Any]:
    if isinstance(result, dict):
        return result
    to_dict = getattr(result, "to_dict", None)
    if callable(to_dict):
        return to_dict()
    return _safe_control_error("tools/call", "control_error", type(result).__name__)


def _safe_control_error(command: str, code: str, message: str) -> dict[str, Any]:
    return {
        "schema_version": "step5.v1",
        "ok": False,
        "command": command,
        "result": None,
        "error": {"code": code, "message": message},
        "receipt_id": None,
        "ts": 0.0,
    }


def _result_response(request_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": request_id, "result": result}


def _error_response(request_id: Any, code: int, message: str) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "error": {"code": code, "message": message},
    }


def _env_values(rows: list[str]) -> dict[str, str]:
    values = {}
    for row in rows:
        key, sep, value = row.partition("=")
        if sep and key:
            values[key] = value
    return values


def _safe_int(value: Any, default: int) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


if __name__ == "__main__":
    raise SystemExit(main())
