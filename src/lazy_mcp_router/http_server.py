from __future__ import annotations

import ipaddress
import json
from dataclasses import asdict, is_dataclass
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import unquote, urlparse

from lazy_mcp_router.backend_compiler import OBSERVABILITY_SCHEMA_VERSION
from lazy_mcp_router.control import ControlPlane, ControlResult
from lazy_mcp_router.redaction import redact
from lazy_mcp_router.router import LazyMcpRouter

CONTROL_SECRET_KEYS = {
    "args",
    "argv",
    "command",
    "commands",
    "env",
    "env_value",
    "env_values",
    "environment",
    "raw_command",
    "raw_args",
}
MAX_CONTROL_BODY_BYTES = 64 * 1024

CONTROL_COMMAND_NAMES = {
    "backends",
    "call_tool",
    "capabilities",
    "describe_tool",
    "list_backends",
    "load_server",
    "load_tool",
    "search_tools",
    "status",
}


def make_handler(router: LazyMcpRouter, token: str | None = None) -> type[BaseHTTPRequestHandler]:
    control = ControlPlane(router)

    class LazyMcpRouterHttpHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if not self._authorized():
                self._send_json(
                    HTTPStatus.UNAUTHORIZED,
                    {"error": "unauthorized"},
                    headers={"WWW-Authenticate": "Bearer"},
                )
                return

            try:
                payload = self._route_get()
            except _NotFound:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})
                return
            except Exception:
                self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "internal_error"})
                return

            self._send_json(HTTPStatus.OK, payload)

        def do_HEAD(self) -> None:
            self._send_method_not_allowed()

        def do_POST(self) -> None:
            if not self._authorized():
                self._send_json(
                    HTTPStatus.UNAUTHORIZED,
                    {"error": "unauthorized"},
                    headers={"WWW-Authenticate": "Bearer"},
                )
                return

            path = urlparse(self.path).path
            if not path.startswith("/control/"):
                self._send_method_not_allowed()
                return

            command = path.removeprefix("/control/")
            payload = self._read_json_body()
            if payload is None:
                self._send_json(
                    HTTPStatus.OK,
                    ControlResult(
                        command=command,
                        ok=False,
                        error={
                            "code": "invalid_json",
                            "message": "request body must be JSON object",
                        },
                    ).to_dict(),
                )
                return
            self._send_json(HTTPStatus.OK, control.execute(command, payload).to_dict())

        def do_PUT(self) -> None:
            self._send_method_not_allowed()

        def do_PATCH(self) -> None:
            self._send_method_not_allowed()

        def do_DELETE(self) -> None:
            self._send_method_not_allowed()

        def log_message(self, format: str, *args: Any) -> None:
            return

        def _route_get(self) -> dict[str, Any]:
            path = urlparse(self.path).path
            if path == "/healthz":
                return router.healthz()
            if path == "/status":
                return router.status()
            if path == "/backends":
                return {"schema_version": OBSERVABILITY_SCHEMA_VERSION, "items": router.backends()}
            if path == "/tools":
                return {"schema_version": OBSERVABILITY_SCHEMA_VERSION, "items": router.tools()}
            if path == "/receipts/recent":
                return {
                    "schema_version": OBSERVABILITY_SCHEMA_VERSION,
                    "items": router.receipts_recent(),
                }
            if path == "/capabilities":
                return {
                    "schema_version": OBSERVABILITY_SCHEMA_VERSION,
                    "items": router.capabilities(),
                }
            if path.startswith("/receipts/"):
                receipt_id = unquote(path.removeprefix("/receipts/"))
                if not receipt_id:
                    raise _NotFound
                receipt = router.receipt(receipt_id)
                if receipt is None:
                    raise _NotFound
                return receipt
            raise _NotFound

        def _authorized(self) -> bool:
            if token is None:
                return True
            return self.headers.get("Authorization") == f"Bearer {token}"

        def _read_json_body(self) -> dict[str, Any] | None:
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                return None
            if length > MAX_CONTROL_BODY_BYTES:
                return None
            try:
                body = self.rfile.read(length).decode("utf-8")
                payload = json.loads(body or "{}")
            except (UnicodeDecodeError, json.JSONDecodeError):
                return None
            if not isinstance(payload, dict):
                return None
            return payload

        def _send_method_not_allowed(self) -> None:
            self._send_json(HTTPStatus.METHOD_NOT_ALLOWED, {"error": "method_not_allowed"})

        def _send_json(
            self,
            status: HTTPStatus,
            payload: Any,
            *,
            headers: dict[str, str] | None = None,
        ) -> None:
            body = json.dumps(
                _safe_payload(payload),
                default=_json_default,
                ensure_ascii=False,
                separators=(",", ":"),
            ).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            if status == HTTPStatus.METHOD_NOT_ALLOWED:
                self.send_header("Allow", "GET")
            for key, value in (headers or {}).items():
                self.send_header(key, value)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

    return LazyMcpRouterHttpHandler


def run_http_server(
    router: LazyMcpRouter,
    host: str = "127.0.0.1",
    port: int = 7791,
    token: str | None = None,
) -> None:
    if token is None and not _is_loopback_host(host):
        raise ValueError("http token is required for non-loopback host")
    with ThreadingHTTPServer((host, port), make_handler(router, token)) as server:
        server.serve_forever()


class _NotFound(Exception):
    pass


def _safe_payload(payload: Any) -> Any:
    return redact(_scrub_control_fields(payload))


def _scrub_control_fields(value: Any) -> Any:
    if isinstance(value, dict):
        cleaned: dict[str, Any] = {}
        for key, item in value.items():
            key_text = str(key)
            if (
                key_text.lower() == "command"
                and isinstance(item, str)
                and item in CONTROL_COMMAND_NAMES
            ):
                cleaned[key_text] = item
                continue
            if key_text.lower() in CONTROL_SECRET_KEYS:
                cleaned[key_text] = "<redacted>"
            else:
                cleaned[key_text] = _scrub_control_fields(item)
        return cleaned
    if isinstance(value, list):
        return [_scrub_control_fields(item) for item in value]
    if isinstance(value, tuple):
        return [_scrub_control_fields(item) for item in value]
    return value


def _json_default(value: Any) -> Any:
    if is_dataclass(value):
        return asdict(value)
    if isinstance(value, set):
        return sorted(value)
    raise TypeError(f"Object of type {type(value).__name__} is not JSON serializable")


def _is_loopback_host(host: str) -> bool:
    normalized = host.strip().lower()
    if normalized in {"localhost", "127.0.0.1", "::1"}:
        return True
    try:
        return ipaddress.ip_address(normalized).is_loopback
    except ValueError:
        return False
