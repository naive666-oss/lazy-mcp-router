# lazy-mcp-router Quickstart

## Install From Git

Install the CLI directly from a Git URL:

```bash
uv tool install git+https://github.com/<owner>/lazy-mcp-router.git
```

For local development from a clone:

```bash
uv run lazy-mcp-router doctor --pretty
```

## First Checks

Run the fast L4 control-plane doctor:

```bash
lazy-mcp-router doctor --pretty
```

Run the full verification gate before declaring an L4 baseline:

```bash
lazy-mcp-router doctor --full --pretty
```

The full doctor checks the MCP change doctor, capability catalog, local quality
checks, Git URL install documentation, and clean-room smoke evidence.

## Inspect Tools

List router-visible tools and backends through the product catalog entrypoint:

```bash
lazy-mcp-router catalog --pretty
lazy-mcp-router catalog --query git --pretty
```

## Onboard Profiles

Preview profile drift without changing Codex config:

```bash
lazy-mcp-router onboard --pretty
```

Apply only managed, ready profiles with explicit confirmation:

```bash
lazy-mcp-router onboard --apply --write --pretty
```

Apply mode creates backups before modifying profile config files and reports the
rollback paths in the JSON output. Observed-only and secret-heavy profiles are
not modified automatically.
