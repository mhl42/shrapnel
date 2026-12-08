"""Runs every reader and adds the findings that need the whole picture."""

from __future__ import annotations

import platform
from datetime import datetime, timezone

from . import __version__
from .agents import claude_code, codex, others
from .context import ScanContext
from .credentials import find_credential_files, secret_env_names
from .model import AgentProfile, Report, Severity

READERS = [claude_code.scan, codex.scan, others.scan_cursor, others.scan_gemini, others.scan_vscode]

# Findings that mean the agent can take some action without asking.
UNPROMPTED_RULES = {"SH001", "SH003", "SH006"}


def acts_unprompted(ctx: ScanContext, agent: str) -> bool:
    return any(f.agent == agent and f.rule in UNPROMPTED_RULES for f in ctx.findings)


def run(ctx: ScanContext) -> Report:
    agents: list[AgentProfile] = []
    for reader in READERS:
        profile = reader(ctx)
        if profile is not None:
            agents.append(profile)

    creds = find_credential_files(ctx)
    env_names = secret_env_names(ctx)
    unprompted = [a.agent for a in agents if acts_unprompted(ctx, a.agent)]

    if creds and agents:
        kinds = sorted({c.kind for c in creds})
        if unprompted:
            ctx.add(
                "SH009",
                Severity.HIGH,
                ", ".join(unprompted),
                f"{len(creds)} credential files are readable by an agent that can act without asking",
                "Found: " + "; ".join(kinds) + ". None of these agents confines file reads by default, "
                "so an injected instruction could read them and send them out.",
            )
        else:
            ctx.add(
                "SH009",
                Severity.LOW,
                "all agents",
                f"{len(creds)} credential files are within reach of your agents",
                "Found: " + "; ".join(kinds) + ". Reads outside the project should still prompt you. "
                "Deny rules or sandbox read limits would remove them from reach entirely.",
            )

    if env_names and agents:
        ctx.add(
            "SH010",
            Severity.MEDIUM if unprompted else Severity.LOW,
            ", ".join(unprompted) if unprompted else "all agents",
            f"{len(env_names)} secret-named environment variable{'s are' if len(env_names) != 1 else ' is'} inherited by agents started from this shell",
            "Commands the agent runs see these variables. Names are listed in the report; values were not read.",
        )

    order = {s: s.rank for s in Severity}
    ctx.findings.sort(key=lambda f: (-order[f.severity], f.rule, f.agent, f.title))
    return Report(
        tool_version=__version__,
        generated_at=datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
        host=platform.system(),
        project=ctx.show(ctx.project) if ctx.project else None,
        agents=agents,
        credential_files=creds,
        secret_env_names=env_names,
        findings=ctx.findings,
    )
