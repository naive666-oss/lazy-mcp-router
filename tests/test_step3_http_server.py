from __future__ import annotations

import json
import threading
from contextlib import contextmanager
from http.server import ThreadingHTTPServer
from typing import Any
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest

from lazy_mcp_router.http_server import make_handler


class StubRouter:
    def __init__(self) -> None:
        self.receipt_id = "evt_123_safe"

    def healthz(self) -> dict[str, Any]:
        return {"ok": True, "session_id": "router_test", "ts": 1.0}

    def status(self) -> dict[str, Any]:
        return {"router_status": "ok", "backend_count": 1, "receipt_count": 1}

    def backends(self) -> list[dict[str, Any]]:
        return [
            {
                "backend_id": "test::repo",
                "state": "COLD",
                "env_keys": ["API_TOKEN"],
                "missing_env_keys": [],
            }
        ]

    def tools(self) -> list[dict[str, Any]]:
        return [{"tool_id": "test::repo::search@abc", "name": "search", "risk": "read"}]

    def receipts_recent(self, limit: int = 20) -> list[dict[str, Any]]:
        return [{"receipt_id": self.receipt_id, "detail": {}, "input_hash": "sha256:abc"}]

    def receipt(self, receipt_id: str) -> dict[str, Any] | None:
        if receipt_id == self.receipt_id:
            return {"receipt_id": receipt_id, "detail": {}, "output_hash": "sha256:def"}
        return None

    def capabilities(self) -> list[dict[str, Any]]:
        return [
            {
                "backend_id": "test::repo",
                "name": "search",
                "command": ["npx", "-y", "mcp-remote", "https://example.test"],
                "env": {"API_TOKEN": "SECRET_CAPABILITY_VALUE"},
                "description": "Bearer sk-live-abcdef123456 should not escape",
            }
        ]

    def search_tools(self, query: str = "", limit: int = 10) -> list[dict[str, Any]]:
        return [
            {
                "tool_id": "test::repo::search@abc",
                "name": "search",
                "query": query,
                "limit": limit,
                "risk": "read",
            }
        ]

    def load_server(self, backend_id: str) -> dict[str, Any]:
        return {"backend_id": backend_id, "state": "HOT", "tool_count": 1}

    def call_tool(
        self,
        tool_id: str,
        arguments: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        return {
            "tool_id": tool_id,
            "result": {
                "message": arguments.get("message", "ok") if arguments else "ok",
                "token": "SECRET_HTTP_CONTROL_VALUE",
            },
        }


@contextmanager
def running_server(router: StubRouter, *, token: str | None = None):
    server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(router, token=token))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        host, port = server.server_address
        yield f"http://{host}:{port}"
    finally:
        server.shutdown()
        thread.join(timeout=2)
        server.server_close()


def get_json(base_url: str, path: str, *, headers: dict[str, str] | None = None) -> dict:
    request = Request(f"{base_url}{path}", headers=headers or {})
    with urlopen(request, timeout=2) as response:
        assert response.headers["Content-Type"] == "application/json; charset=utf-8"
        return json.loads(response.read().decode("utf-8"))


def request_error(
    base_url: str,
    path: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, Any]]:
    request = Request(f"{base_url}{path}", data=b"" if method != "GET" else None, method=method)
    for key, value in (headers or {}).items():
        request.add_header(key, value)
    with pytest.raises(HTTPError) as exc_info:
        urlopen(request, timeout=2)
    error = exc_info.value
    return error.code, json.loads(error.read().decode("utf-8"))


def post_json(
    base_url: str,
    path: str,
    payload: dict[str, Any] | bytes,
    *,
    headers: dict[str, str] | None = None,
) -> dict[str, Any]:
    body = payload if isinstance(payload, bytes) else json.dumps(payload).encode("utf-8")
    request = Request(
        f"{base_url}{path}",
        data=body,
        method="POST",
        headers={"Content-Type": "application/json", **(headers or {})},
    )
    with urlopen(request, timeout=2) as response:
        assert response.headers["Content-Type"] == "application/json; charset=utf-8"
        return json.loads(response.read().decode("utf-8"))


def test_get_routes_return_json_from_safe_router_methods() -> None:
    router = StubRouter()
    with running_server(router) as base_url:
        assert get_json(base_url, "/healthz")["ok"] is True
        assert get_json(base_url, "/status")["router_status"] == "ok"
        backends = get_json(base_url, "/backends")
        assert backends["schema_version"] == "step4.v1"
        assert backends["items"][0]["backend_id"] == "test::repo"
        assert get_json(base_url, "/tools")["items"][0]["name"] == "search"
        assert get_json(base_url, "/receipts/recent")["items"][0]["receipt_id"] == router.receipt_id
        assert get_json(base_url, f"/receipts/{router.receipt_id}")["output_hash"] == "sha256:def"
        capabilities = get_json(base_url, "/capabilities")
        assert capabilities["schema_version"] == "step4.v1"
        assert capabilities["items"][0]["name"] == "search"


def test_unknown_path_and_missing_receipt_return_404() -> None:
    with running_server(StubRouter()) as base_url:
        assert request_error(base_url, "/missing")[0] == 404
        code, payload = request_error(base_url, "/receipts/missing")
        assert code == 404
        assert payload == {"error": "not_found"}


def test_http_surface_is_get_only() -> None:
    with running_server(StubRouter()) as base_url:
        for method in ("PUT", "PATCH", "DELETE"):
            code, payload = request_error(base_url, "/status", method=method)
            assert code == 405
            assert payload == {"error": "method_not_allowed"}
        code, payload = request_error(base_url, "/status", method="POST")
        assert code == 405
        assert payload == {"error": "method_not_allowed"}


def test_control_post_routes_use_safe_envelope() -> None:
    with running_server(StubRouter()) as base_url:
        search = post_json(base_url, "/control/search_tools", {"query": "search", "limit": 3})
        assert search["schema_version"] == "step5.v1"
        assert search["ok"] is True
        assert search["command"] == "search_tools"
        assert search["result"]["items"][0]["query"] == "search"

        load = post_json(base_url, "/control/load_server", {"backend_id": "test::repo"})
        assert load["ok"] is True
        assert load["result"]["state"] == "HOT"

        call = post_json(
            base_url,
            "/control/call_tool",
            {
                "tool_id": "test::repo::search@abc",
                "arguments": {"message": "SECRET_USER_ARGUMENT"},
            },
        )
        body = json.dumps(call)
        assert call["ok"] is True
        assert "SECRET_HTTP_CONTROL_VALUE" not in body
        assert "SECRET_USER_ARGUMENT" not in body


def test_control_post_rejects_bad_json_and_unknown_command_safely() -> None:
    with running_server(StubRouter()) as base_url:
        bad_json = post_json(base_url, "/control/search_tools", b"{not-json")
        assert bad_json["ok"] is False
        assert bad_json["error"]["code"] == "invalid_json"

        unknown = post_json(base_url, "/control/not_a_command", {})
        assert unknown["ok"] is False
        assert unknown["error"]["code"] == "unknown_command"


def test_optional_bearer_token_is_required_without_leaking_token() -> None:
    token = "test-secret-token"
    with running_server(StubRouter(), token=token) as base_url:
        code, payload = request_error(base_url, "/status")
        assert code == 401
        assert payload == {"error": "unauthorized"}
        assert token not in json.dumps(payload)

        code, payload = request_error(
            base_url,
            "/status",
            headers={"Authorization": "Bearer wrong-token"},
        )
        assert code == 401
        assert payload == {"error": "unauthorized"}

        assert (
            get_json(base_url, "/status", headers={"Authorization": f"Bearer {token}"})[
                "router_status"
            ]
            == "ok"
        )
        code, payload = request_error(
            base_url,
            "/control/search_tools",
            method="POST",
            headers={"Content-Type": "application/json"},
        )
        assert code == 401
        assert payload == {"error": "unauthorized"}
        assert (
            post_json(
                base_url,
                "/control/search_tools",
                {"query": "search"},
                headers={"Authorization": f"Bearer {token}"},
            )["ok"]
            is True
        )


def test_responses_redact_secret_patterns_and_raw_control_values() -> None:
    with running_server(StubRouter()) as base_url:
        payload = get_json(base_url, "/capabilities")
        body = json.dumps(payload)
        assert "SECRET_CAPABILITY_VALUE" not in body
        assert "sk-live" not in body
        assert "mcp-remote" not in body
        assert payload["items"][0]["command"] == "<redacted>"
        assert payload["items"][0]["env"] == "<redacted>"
