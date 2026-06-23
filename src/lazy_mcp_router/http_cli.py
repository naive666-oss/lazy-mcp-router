from __future__ import annotations

import argparse
from pathlib import Path

from lazy_mcp_router.activation import build_router_from_activation_manifest
from lazy_mcp_router.backend_compiler import MappingEnvResolver
from lazy_mcp_router.http_server import run_http_server
from lazy_mcp_router.router_factory import build_router_from_codex


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    if args.manifest:
        manifest_kwargs = {"npx_available": True if args.no_npx_check else None}
        if args.config:
            manifest_kwargs["config_path"] = Path(args.config)
        router = build_router_from_activation_manifest(
            Path(args.manifest),
            **manifest_kwargs,
        )
    else:
        router = build_router_from_codex(
            config_path=Path(args.config) if args.config else None,
            env_resolver=MappingEnvResolver(_env_values(args.env)),
            npx_available=True if args.no_npx_check else None,
        )
    try:
        run_http_server(router, host=args.host, port=args.port, token=args.token)
    finally:
        close = getattr(router, "close", None)
        if callable(close):
            close()
    return 0


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="lazy-mcp-router-http")
    parser.add_argument("--manifest")
    parser.add_argument("--config")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=7791)
    parser.add_argument("--token")
    parser.add_argument("--no-npx-check", action="store_true")
    parser.add_argument("--env", action="append", default=[])
    return parser


def _env_values(rows: list[str]) -> dict[str, str]:
    values: dict[str, str] = {}
    for row in rows:
        key, sep, value = row.partition("=")
        if sep and key:
            values[key] = value
    return values


if __name__ == "__main__":
    raise SystemExit(main())
