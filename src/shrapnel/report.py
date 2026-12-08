"""Render a report as Markdown, and compare two JSON reports."""

from __future__ import annotations

from .model import Report, Severity
from .rules import RULES

ICON = {"critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM", "low": "LOW", "info": "INFO"}


def _cell(text: object) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def _counts(report: Report) -> dict[str, int]:
    counts = {s.value: 0 for s in Severity}
    for f in report.findings:
        counts[f.severity.value] += 1
    return counts


def render_markdown(report: Report) -> str:
    out: list[str] = []
    w = out.append
    counts = _counts(report)
    w("# Agent blast radius report")
    w("")
    w(f"Generated {report.generated_at} by shrapnel {report.tool_version} on {report.host}"
      + (f", project `{report.project}`." if report.project else ", no project given."))
    w("")
    if not report.agents:
        w("No supported coding agents were found.")
        return "\n".join(out) + "\n"

    summary = ", ".join(f"{n} {s}" for s, n in counts.items() if n)
    w(f"**{len(report.findings)} findings** across {len(report.agents)} agents: {summary or 'none'}.")
    w("")

    w("## Blast radius by agent")
    w("")
    w("| Agent | Approval | Shell commands | Network | Can write | MCP servers (auto-approved) |")
    w("| --- | --- | --- | --- | --- | --- |")
    for a in report.agents:
        enabled = [s for s in a.mcp_servers if s.enabled]
        auto = [s for s in enabled if s.auto_approved]
        w(f"| {_cell(a.agent)} | {_cell(a.approval)} | {_cell(a.shell_sandbox)} | {_cell(a.network)} | "
          f"{_cell(', '.join(a.write_scope) or 'unknown')} | {len(enabled)} ({len(auto)}) |")
    w("")

    w("## Findings")
    w("")
    if not report.findings:
        w("No findings.")
    for f in report.findings:
        w(f"### {ICON[f.severity.value]} {f.rule}: {f.title}")
        w("")
        w(f"{f.detail}")
        w("")
        meta = f"Agent: {f.agent}."
        if f.source:
            meta += f" Source: `{f.source}`."
        w(f"_{meta} Rule: {RULES.get(f.rule, '')}._")
        w("")

    servers = [s for a in report.agents for s in a.mcp_servers]
    if servers:
        w("## MCP servers")
        w("")
        w("| Agent | Server | Scope | Enabled | Runs | Auto-approved | Env vars it gets |")
        w("| --- | --- | --- | --- | --- | --- | --- |")
        for s in servers:
            w(f"| {_cell(s.agent)} | {_cell(s.name)} | {s.scope} | {'yes' if s.enabled else 'no'} | "
              f"`{_cell(s.target)}` | {'yes' if s.auto_approved else 'no'} | {_cell(', '.join(s.env_keys) or '-')} |")
        w("")

    hooks = [h for a in report.agents for h in a.hooks]
    if hooks:
        w("## Hooks")
        w("")
        w("| Agent | Event | Command | Source |")
        w("| --- | --- | --- | --- |")
        for h in hooks:
            w(f"| {_cell(h.agent)} | {_cell(h.event)} | `{_cell(h.command)}` | `{_cell(h.source)}` |")
        w("")

    if report.credential_files or report.secret_env_names:
        w("## Credentials within reach")
        w("")
        for c in report.credential_files:
            w(f"- `{c.path}`: {c.kind}")
        if report.secret_env_names:
            w(f"- Environment variables (names only): {', '.join(f'`{n}`' for n in report.secret_env_names)}")
        w("")

    w("## Configuration read")
    w("")
    for a in report.agents:
        files = ", ".join(f"`{p}`" for p in a.config_files) or "agent folder found, no config files"
        w(f"- **{a.agent}**: {files}")
        for n in a.notes:
            w(f"    - {n}")
    w("")
    w("shrapnel reads configuration only. It never runs MCP servers, never contacts the network, "
      "and never writes secret values into this report.")
    return "\n".join(out) + "\n"


def diff(old: dict, new: dict) -> str:
    """Markdown summary of what changed between two JSON reports."""
    def fkey(f: dict) -> str:
        return f"{f['rule']}|{f['agent']}|{f['title']}|{f.get('source', '')}"

    def skey(s: dict) -> str:
        return f"{s['agent']}|{s['name']}|{s['scope']}"

    old_f = {fkey(f): f for f in old.get("findings", [])}
    new_f = {fkey(f): f for f in new.get("findings", [])}
    old_s = {skey(s): s for a in old.get("agents", []) for s in a.get("mcp_servers", [])}
    new_s = {skey(s): s for a in new.get("agents", []) for s in a.get("mcp_servers", [])}

    out = [f"# Blast radius changes: {old.get('generated_at')} to {new.get('generated_at')}", ""]
    sections = [
        ("New findings", [new_f[k] for k in new_f.keys() - old_f.keys()]),
        ("Resolved findings", [old_f[k] for k in old_f.keys() - new_f.keys()]),
    ]
    for title, items in sections:
        out.append(f"## {title} ({len(items)})")
        out.append("")
        for f in sorted(items, key=lambda f: (-Severity(f["severity"]).rank, f["rule"])):
            out.append(f"- **{f['severity'].upper()}** {f['rule']} {f['agent']}: {f['title']}")
        out.append("")
    added = sorted(new_s.keys() - old_s.keys())
    removed = sorted(old_s.keys() - new_s.keys())
    out.append(f"## MCP servers added ({len(added)}) and removed ({len(removed)})")
    out.append("")
    out += [f"- added: {new_s[k]['agent']} / {new_s[k]['name']} ({new_s[k]['scope']})" for k in added]
    out += [f"- removed: {old_s[k]['agent']} / {old_s[k]['name']} ({old_s[k]['scope']})" for k in removed]
    out.append("")
    return "\n".join(out)
