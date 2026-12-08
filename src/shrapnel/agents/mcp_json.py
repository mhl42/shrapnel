"""Parser for the common `mcpServers` JSON shape used by most agents."""

from __future__ import annotations

from pathlib import Path

from ..context import ScanContext
from ..model import McpServer, Severity
from ..util import bearer_in_header, command_line, looks_like_inline_secret, scrub_url, url_has_credential


def parse_servers(
    ctx: ScanContext,
    agent: str,
    servers: object,
    scope: str,
    source: Path,
) -> list[McpServer]:
    if not isinstance(servers, dict):
        return []
    out: list[McpServer] = []
    for name, spec in servers.items():
        if not isinstance(spec, dict):
            continue
        url = spec.get("url") or spec.get("httpUrl") or spec.get("serverUrl")
        if isinstance(url, str):
            transport, target = "http", scrub_url(url)
        else:
            transport, target = "stdio", command_line(spec.get("command"), spec.get("args"))

        env = spec.get("env") if isinstance(spec.get("env"), dict) else {}
        headers = spec.get("headers") if isinstance(spec.get("headers"), dict) else {}
        inline = sorted(k for k, v in env.items() if looks_like_inline_secret(k, v))
        inline += sorted(
            f"header:{k}" for k, v in headers.items() if looks_like_inline_secret(k, v) or bearer_in_header(v)
        )
        if isinstance(url, str) and url_has_credential(url):
            inline.append("url")

        server = McpServer(
            agent=agent,
            name=str(name),
            scope=scope,
            source=ctx.show(source),
            transport=transport,
            target=target,
            env_keys=sorted(env.keys()),
            inline_secret_keys=inline,
            auto_approved=bool(spec.get("trust") is True or spec.get("alwaysAllow") or spec.get("autoApprove")),
            enabled=not bool(spec.get("disabled")),
        )
        out.append(server)
        if inline:
            ctx.add(
                "SH002",
                Severity.HIGH,
                agent,
                f"MCP server '{name}' has a credential written into its config",
                f"Keys holding literal values: {', '.join(inline)}. Anything that can read this file, "
                "including the agent itself, gets the credential. Move it to an environment variable "
                "or the OS keychain.",
                source,
            )
    return out
