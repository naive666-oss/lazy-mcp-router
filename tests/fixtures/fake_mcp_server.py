from __future__ import annotations

import argparse
import json
import sys
import time
from typing import Any

SECRET = "SECRET_FAKE_TOKEN_123"


def emit(payload: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(payload, sort_keys=True) + "\n")
    sys.stdout.flush()


def emit_response(request: dict[str, Any], result: dict[str, Any]) -> None:
    if request.get("jsonrpc") == "2.0" and "id" in request:
        emit({"jsonrpc": "2.0", "id": request["id"], "result": result})
        return
    emit(result)


def read_requests() -> list[dict[str, Any]]:
    for line in sys.stdin:
        yield json.loads(line)


def tool_schema(scenario: str) -> dict[str, Any]:
    return {
        "type": "object",
        "properties": {
            "message": {"type": "string"},
            "scenario": {"const": scenario},
        },
        "additionalProperties": True,
    }


def tools_for(scenario: str) -> list[dict[str, Any]]:
    if scenario == "agentmemory_core":
        return [
            {
                "name": "memory_recall",
                "description": "Read memories",
                "inputSchema": {"type": "object"},
            },
            {
                "name": "memory_search",
                "description": "Search memories",
                "inputSchema": {"type": "object"},
            },
            {
                "name": "memory_save",
                "description": "Write memory",
                "inputSchema": {"type": "object"},
            },
        ]
    return [
        {
            "name": "echo",
            "description": f"Echo tool for {scenario}",
            "inputSchema": tool_schema(scenario),
        }
    ]


def handle_request(scenario: str, request: dict[str, Any]) -> None:
    method = request["method"]
    if method == "notifications/initialized":
        return

    if method == "initialize":
        if scenario == "slow_start":
            time.sleep(10)
        if scenario == "spam_before_initialize":
            while True:
                emit({"jsonrpc": "2.0", "id": 999999, "result": {"noise": True}})
                time.sleep(0.03)
        emit_response(request, {"protocolVersion": "fake-stdio-mcp-v1"})
        return

    if method == "tools/list":
        if scenario == "invalid_tools_payload":
            emit_response(request, {"tools": [{"description": "missing tool name"}]})
            return
        emit_response(request, {"tools": tools_for(scenario)})
        return

    if method == "tools/call":
        if scenario == "hang_on_call":
            while True:
                time.sleep(10)
        params = request.get("params", {})
        arguments = params.get("arguments", {})
        if scenario == "secret_leak":
            sys.stderr.write(f"leaked stderr token={SECRET}\n")
            sys.stderr.flush()
            emit_response(request, {"result": {"message": SECRET, "arguments": arguments}})
            return
        emit_response(
            request,
            {"result": {"message": arguments.get("message", "ok"), "scenario": scenario}},
        )
        return

    emit({"error": f"unknown method: {method}"})


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--scenario", required=True)
    args = parser.parse_args()

    if args.scenario == "crash_on_start":
        sys.stderr.write("crash_on_start failed with token=SECRET_CRASH_TOKEN\n")
        sys.stderr.flush()
        return 42

    for request in read_requests():
        handle_request(args.scenario, request)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
