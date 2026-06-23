from __future__ import annotations

import json

from lazy_mcp_router.clean_room_smoke import (
    DEFAULT_REPO_ROOT,
    CleanRoomSmokeConfig,
    run_clean_room_smoke,
)

DEFAULT_ARTIFACT_PATH = DEFAULT_REPO_ROOT / "state" / "step10.11-gitmcp-smoke.json"


def gitmcp_smoke_prompt() -> str:
    return (
        "Use only the MCP server named lazy-mcp-router. First enumerate the router tools "
        "it exposes. "
        "Call list_backends and record backend_count. Then call search_tools with query "
        '"fetch generic". Pick the first tool_id from backend repo-ops::git-mcp. Call load_tool '
        'for that tool_id, then call call_tool with arguments {"url":"https://gitmcp.io/docs"}. '
        "Return compact JSON only with keys visible_router_tools, backend_count, first_tool_id, "
        "load_ok, call_ok, call_result_contains, error. Set call_result_contains true only if "
        "the result mentions GitMCP or MCP Server URL."
    )


def main(argv: list[str] | None = None) -> int:
    config = CleanRoomSmokeConfig(
        artifact_path=DEFAULT_ARTIFACT_PATH,
        caller="codex-mcp-step10-11-gitmcp",
        timeout_s=180,
        step="10.11",
        prompt=gitmcp_smoke_prompt(),
    )
    result = run_clean_room_smoke(config)
    print(json.dumps(result, ensure_ascii=False, sort_keys=True, indent=2))
    return 0 if result["status"] == "ok" else 1


if __name__ == "__main__":
    raise SystemExit(main())
