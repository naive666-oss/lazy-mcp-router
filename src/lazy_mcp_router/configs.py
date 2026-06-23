from __future__ import annotations

from lazy_mcp_router.models import BackendConfig, BackendProtocol


def git_mcp_docs_backend(
    *,
    startup_timeout_s: float = 45.0,
    call_timeout_s: float = 45.0,
    idle_ttl_s: float = 60.0,
) -> BackendConfig:
    return BackendConfig(
        profile="real-smoke",
        server="git-mcp",
        protocol=BackendProtocol.MCP_STDIO,
        command=["npx", "-y", "mcp-remote", "https://gitmcp.io/docs"],
        allowed_tools={"fetch_generic_url_content"},
        declared_tools=[
            {
                "name": "fetch_generic_url_content",
                "description": "Fetch content from a public documentation URL through GitMCP.",
                "risk": "read",
                "requiresAuth": False,
            }
        ],
        startup_timeout_s=startup_timeout_s,
        call_timeout_s=call_timeout_s,
        idle_ttl_s=idle_ttl_s,
    )
