from __future__ import annotations

import io
import json
import sys
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from lazy_mcp_router.mcp_server import main, run_mcp_stdio_server
from lazy_mcp_router.models import BackendConfig, BackendProtocol, BackendState
from lazy_mcp_router.router import LazyMcpRouter

FIXTURE = Path(__file__).parent / "fixtures" / "fake_mcp_server.py"


def backend() -> BackendConfig:
    return BackendConfig(
        profile="test",
        server="repo",
        protocol=BackendProtocol.MCP_STDIO,
        command=[sys.executable, str(FIXTURE), "--scenario", "normal"],
        allowed_tools={"echo"},
        declared_tools=[
            {
                "name": "echo",
                "description": "Step 7 MCP router tool",
                "risk": "read",
                "inputSchema": {
                    "type": "object",
                    "properties": {"message": {"type": "string"}},
                },
            }
        ],
        startup_timeout_s=0.5,
        call_timeout_s=0.5,
        idle_ttl_s=0.2,
    )


def router_factory(router: LazyMcpRouter):
    def build(**_kwargs: Any) -> LazyMcpRouter:
        return router

    return build


def rpc(request_id: int, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
    payload: dict[str, Any] = {"jsonrpc": "2.0", "id": request_id, "method": method}
    if params is not None:
        payload["params"] = params
    return payload


def run_requests(router: LazyMcpRouter, requests: list[dict[str, Any]]) -> list[dict[str, Any]]:
    input_stream = io.StringIO(
        "\n".join(json.dumps(request, sort_keys=True) for request in requests) + "\n"
    )
    output_stream = io.StringIO()
    assert run_mcp_stdio_server(router, input_stream=input_stream, output_stream=output_stream) == 0
    return [json.loads(line) for line in output_stream.getvalue().splitlines()]


def tool_result(response: dict[str, Any]) -> dict[str, Any]:
    return response["result"]["structuredContent"]


@contextmanager
def proxy_control_server():
    requests: list[dict[str, Any]] = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            payload = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
            command = self.path.removeprefix("/control/")
            requests.append(
                {
                    "path": self.path,
                    "command": command,
                    "payload": payload,
                    "authorization": self.headers.get("Authorization"),
                }
            )
            result: Any = {}
            if command == "list_backends":
                result = {"items": [{"backend_id": "synthetic::canary", "state": "HOT"}]}
            elif command == "search_tools":
                result = {"items": [{"tool_id": "synthetic::canary::echo@abc", "name": "echo"}]}
            elif command == "load_tool":
                result = {"loaded_from_backend": True, "tool_id": payload["tool_id"]}
            elif command == "call_tool":
                result = {
                    "result": {
                        "message": payload["arguments"].get("message"),
                        "caller_in_args": "caller" in payload["arguments"],
                    },
                    "latency_ms": 1,
                }
            response = {
                "schema_version": "step5.v1",
                "ok": True,
                "command": command,
                "result": result,
                "error": None,
                "receipt_id": f"evt_{command}",
                "ts": 1.0,
            }
            body = json.dumps(response).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        host, port = server.server_address
        yield f"http://{host}:{port}", requests
    finally:
        server.shutdown()
        thread.join(timeout=2)
        server.server_close()


def test_mcp_tools_list_exposes_only_router_meta_tools() -> None:
    router = LazyMcpRouter([backend()])
    responses = run_requests(
        router,
        [
            rpc(1, "initialize", {}),
            rpc(2, "tools/list", {}),
        ],
    )

    assert responses[0]["result"]["serverInfo"]["name"] == "lazy-mcp-router"
    tools = responses[1]["result"]["tools"]
    assert [tool["name"] for tool in tools] == [
        "list_backends",
        "search_tools",
        "load_tool",
        "call_tool",
    ]


def test_mcp_search_and_list_backends_do_not_start_backend() -> None:
    router = LazyMcpRouter([backend()])
    responses = run_requests(
        router,
        [
            rpc(
                1,
                "tools/call",
                {"name": "list_backends", "arguments": {}},
            ),
            rpc(
                2,
                "tools/call",
                {"name": "search_tools", "arguments": {"query": "echo", "limit": 3}},
            ),
        ],
    )

    assert tool_result(responses[0])["ok"] is True
    assert tool_result(responses[1])["ok"] is True
    assert router.registry.get_runtime("test::repo").state == BackendState.COLD


def test_mcp_load_tool_starts_owning_backend_and_returns_loaded_schema() -> None:
    router = LazyMcpRouter([backend()])
    tool_id = router.search_tools("echo")[0]["tool_id"]
    responses = run_requests(
        router,
        [
            rpc(
                1,
                "tools/call",
                {"name": "load_tool", "arguments": {"tool_id": tool_id}},
            )
        ],
    )

    envelope = tool_result(responses[0])
    assert envelope["ok"] is True
    assert envelope["command"] == "load_tool"
    assert envelope["receipt_id"].startswith("evt_")
    assert envelope["result"]["loaded_from_backend"] is True
    assert router.registry.get_runtime("test::repo").state == BackendState.HOT


def test_mcp_call_tool_uses_safe_envelope_and_redacts_arguments() -> None:
    router = LazyMcpRouter([backend()])
    tool_id = router.search_tools("echo")[0]["tool_id"]
    responses = run_requests(
        router,
        [
            rpc(
                1,
                "tools/call",
                {
                    "name": "call_tool",
                    "arguments": {
                        "tool_id": tool_id,
                        "arguments": {"message": "SECRET_MCP_ARGUMENT"},
                    },
                },
            )
        ],
    )

    envelope = tool_result(responses[0])
    assert envelope["ok"] is True
    assert responses[0]["result"]["isError"] is False
    assert "SECRET_MCP_ARGUMENT" not in json.dumps(responses[0])


def test_mcp_server_main_accepts_factory_without_touching_real_codex() -> None:
    router = LazyMcpRouter([backend()])
    input_stream = io.StringIO(json.dumps(rpc(1, "tools/list", {})) + "\n")
    output_stream = io.StringIO()

    assert (
        main(
            [],
            router_factory=router_factory(router),
            input_stream=input_stream,
            output_stream=output_stream,
        )
        == 0
    )
    assert json.loads(output_stream.getvalue())["result"]["tools"][0]["name"] == "list_backends"


def test_mcp_proxy_mode_does_not_construct_direct_router() -> None:
    def forbidden_router_factory(**_kwargs: Any) -> LazyMcpRouter:
        raise AssertionError("proxy mode must not construct a direct router")

    with proxy_control_server() as (base_url, _requests):
        input_stream = io.StringIO(json.dumps(rpc(1, "tools/list", {})) + "\n")
        output_stream = io.StringIO()

        assert (
            main(
                ["--proxy-url", base_url],
                router_factory=forbidden_router_factory,
                input_stream=input_stream,
                output_stream=output_stream,
            )
            == 0
        )

    tools = json.loads(output_stream.getvalue())["result"]["tools"]
    assert [tool["name"] for tool in tools] == [
        "list_backends",
        "search_tools",
        "load_tool",
        "call_tool",
    ]


def test_mcp_proxy_mode_posts_control_commands_with_caller_metadata(monkeypatch) -> None:
    monkeypatch.setenv("LAZY_ROUTER_TOKEN", "proxy-token")
    requests = [
        rpc(1, "tools/call", {"name": "list_backends", "arguments": {}}),
        rpc(2, "tools/call", {"name": "search_tools", "arguments": {"query": "echo"}}),
        rpc(
            3,
            "tools/call",
            {
                "name": "load_tool",
                "arguments": {"tool_id": "synthetic::canary::echo@abc"},
            },
        ),
        rpc(
            4,
            "tools/call",
            {
                "name": "call_tool",
                "arguments": {
                    "tool_id": "synthetic::canary::echo@abc",
                    "arguments": {"message": "proxy-ok"},
                },
            },
        ),
    ]

    with proxy_control_server() as (base_url, seen):
        input_stream = io.StringIO(
            "\n".join(json.dumps(request, sort_keys=True) for request in requests) + "\n"
        )
        output_stream = io.StringIO()

        assert (
            main(
                [
                    "--proxy-url",
                    base_url,
                    "--proxy-token-env",
                    "LAZY_ROUTER_TOKEN",
                    "--caller",
                    "codex-test",
                ],
                input_stream=input_stream,
                output_stream=output_stream,
            )
            == 0
        )

    responses = [json.loads(line) for line in output_stream.getvalue().splitlines()]
    assert [item["command"] for item in seen] == [
        "list_backends",
        "search_tools",
        "load_tool",
        "call_tool",
    ]
    assert [tool_result(response)["ok"] for response in responses] == [True, True, True, True]
    assert tool_result(responses[-1])["result"]["result"]["message"] == "proxy-ok"
    assert tool_result(responses[-1])["result"]["result"]["caller_in_args"] is False
    assert {item["authorization"] for item in seen} == {"Bearer proxy-token"}
    for item in seen:
        assert item["payload"]["caller"] == "codex-test"
        assert item["payload"]["caller_session_id"].startswith("mcp_proxy_")
        assert item["payload"]["caller_request_id"] in {"1", "2", "3", "4"}
    assert "caller" not in seen[-1]["payload"]["arguments"]


def test_mcp_proxy_mode_returns_safe_error_for_unreachable_daemon() -> None:
    input_stream = io.StringIO(
        json.dumps(rpc(1, "tools/call", {"name": "list_backends", "arguments": {}})) + "\n"
    )
    output_stream = io.StringIO()

    assert (
        main(
            ["--proxy-url", "http://127.0.0.1:1", "--proxy-timeout-s", "0.1"],
            input_stream=input_stream,
            output_stream=output_stream,
        )
        == 0
    )

    response = json.loads(output_stream.getvalue())
    envelope = tool_result(response)
    assert envelope["ok"] is False
    assert envelope["error"]["code"] in {"http_error", "timeout"}
    assert response["result"]["isError"] is True
