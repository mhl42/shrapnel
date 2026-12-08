"""OpenAI Codex CLI: $CODEX_HOME/config.toml and project .codex/config.toml.

Keys follow the Codex configuration reference as of December 2026.
"""

from __future__ import annotations

from pathlib import Path

from ..context import ScanContext
from ..model import AgentProfile, Hook, McpServer, Severity
from ..util import bearer_in_header, command_line, looks_like_inline_secret, read_toml, scrub_url, url_has_credential

AGENT = "Codex"


def _codex_home(ctx: ScanContext) -> Path:
    env = ctx.environ.get("CODEX_HOME")
    return Path(env) if env else ctx.home / ".codex"


def scan(ctx: ScanContext) -> AgentProfile | None:
    home = _codex_home(ctx)
    user_path = home / "config.toml"
    layers: list[tuple[str, Path, dict]] = []
    if (cfg := read_toml(user_path)) is not None:
        layers.append(("user", user_path, cfg))
    if ctx.project:
        proj_path = ctx.project / ".codex" / "config.toml"
        if (cfg := read_toml(proj_path)) is not None:
            layers.append(("project", proj_path, cfg))
    if not layers and not home.is_dir():
        return None

    profile = AgentProfile(agent=AGENT, config_files=[ctx.show(p) for _, p, _ in layers])

    def get(key: str):
        for scope, path, cfg in reversed(layers):  # project overrides user
            if key in cfg:
                return cfg[key], path
        return None, None

    approval, approval_src = get("approval_policy")
    sandbox, sandbox_src = get("sandbox_mode")
    perms_name, perms_src = get("default_permissions")
    sww, _ = get("sandbox_workspace_write")
    sww = sww if isinstance(sww, dict) else {}

    if isinstance(approval, dict):
        profile.approval = "granular: " + ", ".join(f"{k}={v}" for k, v in (approval.get("granular") or {}).items())
    else:
        profile.approval = str(approval) if approval else "default (on-request)"

    if perms_name:
        profile.shell_sandbox = f"permission profile {perms_name}"
        full = perms_name == ":danger-full-access"
    else:
        profile.shell_sandbox = str(sandbox) if sandbox else "default (read-only until the folder is trusted)"
        full = sandbox == "danger-full-access"

    if full:
        profile.shell_sandbox += ": no sandbox, commands run with your full user rights"
        profile.network = "unrestricted"
        profile.write_scope = ["anywhere you can write"]
    else:
        profile.write_scope = ["the workspace"] + [str(r) for r in sww.get("writable_roots", []) or []]
        net = sww.get("network_access")
        profile.network = "allowed from the sandbox" if net else "blocked in the sandbox"
        if net:
            ctx.add(
                "SH008",
                Severity.LOW,
                AGENT,
                "Network access is on inside the workspace sandbox",
                "Commands the agent runs can send data to any host. Leave network_access off, or "
                "use a permission profile with a domain allowlist.",
                sandbox_src or approval_src or "",
            )

    never = approval == "never"
    if never and full:
        ctx.add(
            "SH001",
            Severity.CRITICAL,
            AGENT,
            "approval_policy is never and there is no sandbox",
            "Codex runs any command with your full rights and never asks. This is the widest "
            "blast radius an agent can have.",
            approval_src,
        )
    elif full:
        ctx.add(
            "SH007",
            Severity.HIGH,
            AGENT,
            "Sandbox is off (danger-full-access)",
            "Approved commands can read every file you can and reach any host.",
            sandbox_src or perms_src,
        )
    elif never:
        ctx.add(
            "SH001",
            Severity.MEDIUM,
            AGENT,
            "approval_policy is never",
            "Codex never asks. The sandbox still limits writes and network, so its settings "
            "are now the only line of defence.",
            approval_src,
        )

    inherit = None
    for _, _, cfg in layers:
        sep = cfg.get("shell_environment_policy")
        if isinstance(sep, dict) and "inherit" in sep:
            inherit = sep["inherit"]
    profile.notes.append(f"shell environment inherit: {inherit or 'all (default)'}")

    for scope, path, cfg in layers:
        _hooks(ctx, profile, cfg, path)
        _mcp(ctx, profile, cfg, scope, path)
    return profile


def _hooks(ctx: ScanContext, profile: AgentProfile, cfg: dict, path: Path) -> None:
    hooks = cfg.get("hooks")
    if not isinstance(hooks, dict):
        return
    for event, groups in hooks.items():
        for group in groups if isinstance(groups, list) else []:
            for h in (group.get("hooks") if isinstance(group, dict) else None) or []:
                if isinstance(h, dict) and h.get("command"):
                    profile.hooks.append(Hook(AGENT, str(event), str(h["command"]), ctx.show(path)))


def _env_var_names(env_vars: object) -> set[str]:
    names: set[str] = set()
    for item in env_vars if isinstance(env_vars, list) else []:
        if isinstance(item, str):
            names.add(item)
        elif isinstance(item, dict) and isinstance(item.get("name"), str):
            names.add(item["name"])
    return names


def _mcp(ctx: ScanContext, profile: AgentProfile, cfg: dict, scope: str, path: Path) -> None:
    servers = cfg.get("mcp_servers")
    if not isinstance(servers, dict):
        return
    for name, spec in servers.items():
        if not isinstance(spec, dict):
            continue
        url = spec.get("url")
        env = spec.get("env") if isinstance(spec.get("env"), dict) else {}
        headers = spec.get("http_headers") if isinstance(spec.get("http_headers"), dict) else {}
        inline = sorted(k for k, v in env.items() if looks_like_inline_secret(k, v))
        inline += sorted(f"header:{k}" for k, v in headers.items() if looks_like_inline_secret(k, v) or bearer_in_header(v))
        if isinstance(url, str) and url_has_credential(url):
            inline.append("url")
        oauth = spec.get("oauth") if isinstance(spec.get("oauth"), dict) else {}
        if looks_like_inline_secret("client_secret", oauth.get("client_secret")):
            inline.append("oauth.client_secret")

        tool_modes = {
            t: (v.get("approval_mode") if isinstance(v, dict) else None)
            for t, v in (spec.get("tools") or {}).items()
        } if isinstance(spec.get("tools"), dict) else {}
        default_mode = spec.get("default_tools_approval_mode")
        auto = default_mode == "auto" or any(m == "auto" for m in tool_modes.values())

        server = McpServer(
            agent=AGENT,
            name=str(name),
            scope=scope,
            source=ctx.show(path),
            transport="http" if isinstance(url, str) else "stdio",
            target=scrub_url(url) if isinstance(url, str) else command_line(spec.get("command"), spec.get("args")),
            env_keys=sorted(set(env.keys()) | _env_var_names(spec.get("env_vars"))),
            inline_secret_keys=inline,
            auto_approved=auto,
            enabled=spec.get("enabled", True) is not False,
        )
        profile.mcp_servers.append(server)
        if inline:
            ctx.add(
                "SH002",
                Severity.HIGH,
                AGENT,
                f"MCP server '{name}' has a credential written into its config",
                f"Keys holding literal values: {', '.join(inline)}. Use bearer_token_env_var or env_vars instead.",
                path,
            )
        if auto:
            which = "all tools" if default_mode == "auto" else ", ".join(t for t, m in tool_modes.items() if m == "auto")
            ctx.add(
                "SH006",
                Severity.MEDIUM,
                AGENT,
                f"MCP server '{name}' runs {which} without asking",
                "An injected instruction can call these tools with no prompt.",
                path,
            )
