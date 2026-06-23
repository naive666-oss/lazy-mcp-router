from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from lazy_mcp_router.cli import main, run_cli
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
                "description": "Step 5.5 CLI tool",
                "risk": "read",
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


def test_cli_status_search_and_backends_return_safe_envelopes_without_starting_backend() -> None:
    router = LazyMcpRouter([backend()])
    try:
        code, status = run_cli(["status"], router_factory=router_factory(router))
        assert code == 0
        assert status["schema_version"] == "step5.v1"
        assert status["ok"] is True
        assert status["command"] == "status"

        code, search = run_cli(
            ["search", "echo", "--limit", "3"],
            router_factory=router_factory(router),
        )
        assert code == 0
        assert search["ok"] is True
        assert search["command"] == "search_tools"
        assert search["result"]["items"][0]["name"] == "echo"
        assert router.registry.get_runtime("test::repo").state == BackendState.COLD

        code, backends = run_cli(["backends"], router_factory=router_factory(router))
        assert code == 0
        assert backends["command"] == "list_backends"
        assert backends["result"]["items"][0]["backend_id"] == "test::repo"
    finally:
        router.close()


def test_cli_load_and_call_route_through_control_plane_and_redact_arguments() -> None:
    router = LazyMcpRouter([backend()])
    try:
        code, load = run_cli(["load", "test::repo"], router_factory=router_factory(router))
        assert code == 0
        assert load["ok"] is True
        assert load["result"]["state"] == BackendState.HOT.value

        tool_id = run_cli(["search", "echo"], router_factory=router_factory(router))[1]["result"][
            "items"
        ][0]["tool_id"]
        code, call = run_cli(
            [
                "call",
                tool_id,
                "--arguments-json",
                '{"message":"SECRET_CLI_ARGUMENT"}',
            ],
            router_factory=router_factory(router),
        )
        assert code == 0
        assert call["ok"] is True
        assert call["command"] == "call_tool"
        assert "SECRET_CLI_ARGUMENT" not in json.dumps(call)
    finally:
        router.close()


def test_cli_call_accepts_arguments_file_and_stdin(tmp_path: Path) -> None:
    router = LazyMcpRouter([backend()])
    try:
        tool_id = run_cli(["search", "echo"], router_factory=router_factory(router))[1]["result"][
            "items"
        ][0]["tool_id"]
        args_file = tmp_path / "args.json"
        args_file.write_text('{"message": "from-file"}', encoding="utf-8")

        code, file_call = run_cli(
            ["call", tool_id, "--arguments-file", str(args_file)],
            router_factory=router_factory(router),
        )
        assert code == 0
        assert file_call["result"]["result"]["message"] == "from-file"

        code, stdin_call = run_cli(
            ["call", tool_id, "--arguments-stdin"],
            stdin='{"message": "from-stdin"}',
            router_factory=router_factory(router),
        )
        assert code == 0
        assert stdin_call["result"]["result"]["message"] == "from-stdin"
    finally:
        router.close()


def test_cli_invalid_json_and_unknown_subcommand_return_safe_errors() -> None:
    router = LazyMcpRouter([backend()])
    try:
        tool_id = run_cli(["search", "echo"], router_factory=router_factory(router))[1]["result"][
            "items"
        ][0]["tool_id"]
        code, invalid = run_cli(
            ["call", tool_id, "--arguments-json", "{bad-json"],
            router_factory=router_factory(router),
        )
        assert code == 2
        assert invalid["ok"] is False
        assert invalid["error"]["code"] == "invalid_json"

        code, unknown = run_cli(["not-a-command"], router_factory=router_factory(router))
        assert code == 2
        assert unknown["ok"] is False
        assert unknown["error"]["code"] == "invalid_cli"
    finally:
        router.close()


def test_cli_main_prints_pretty_json(capsys) -> None:
    router = LazyMcpRouter([backend()])
    try:
        code = main(["--pretty", "status"], router_factory=router_factory(router))
        assert code == 0
        output = capsys.readouterr().out
        assert "\n  " in output
        payload = json.loads(output)
        assert payload["command"] == "status"
    finally:
        router.close()
