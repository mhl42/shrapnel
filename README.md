# shrapnel

**What could your AI coding agent hit if someone steered it?**

shrapnel reads the configuration of the coding agents on your machine (Claude Code, Codex, Cursor, Gemini CLI and VS Code) and writes a one-page blast radius report. The report covers what each agent may do without asking you, which shell sandbox confines it, where it can write, what network it can reach, which MCP servers and hooks it runs, and which credentials sit within its reach.

Prompt injection tests tell you whether a hidden instruction reaches your agent. shrapnel tells you how bad it would be if one did.

It runs locally, reads files only, and sends nothing anywhere.

## Quick start

Python 3.11 or later. No dependencies.

```bash
pipx install git+https://github.com/mhl42/shrapnel
cd ~/code/my-project
shrapnel scan                 # short summary: each agent and its top risks
shrapnel scan --verbose       # full Markdown report with details and fixes
shrapnel scan --no-project    # user-level config only
shrapnel scan --format json -o today.json
shrapnel diff last-week.json today.json
shrapnel scan --fail-on high  # exit 1 in CI if anything high or critical turns up
```

## What it looks like

The default output, from the test fixture in `tests/test_scan.py`:

```text
shrapnel 0.3.0 in my-project: 2 critical, 5 high, 7 medium, 1 low

Claude Code  acts without asking · no sandbox · network open · 2 MCP servers (2 auto-approved)
  CRITICAL  Default mode is bypassPermissions
  HIGH      MCP server 'github' has a credential written into its config
  HIGH      Working directories include '~/'
  ... 6 more

Codex        acts without asking · no sandbox · network open · 1 MCP server (1 auto-approved)
  CRITICAL  approval_policy is never and there is no sandbox
  HIGH      MCP server 'linear' has a credential written into its config
  MEDIUM    MCP server 'linear' runs all tools without asking

Cursor       1 MCP server
  HIGH      MCP server 'db' has a credential written into its config

HIGH      3 credential files are readable by an agent that can act without asking
MEDIUM    1 secret-named environment variable is inherited by agents started from this shell
```

`--verbose` adds what each finding means and how to fix it, plus every MCP server with the command or URL it runs (secrets redacted), every hook, every credential file found, and every config file read.

## Rules

| Rule | What it flags |
| --- | --- |
| SH001 | The agent acts without asking: Claude Code `bypassPermissions` or `auto`, Codex `approval_policy = "never"` |
| SH002 | A literal credential in an agent config file: MCP `env`, headers, URLs, OAuth client secrets |
| SH003 | An allow rule that approves arbitrary code or network use, such as `Bash`, `Bash(curl:*)`, `Bash(python *)`, or Cursor `Shell(*)` |
| SH004 | A repository can start MCP servers without review (`enableAllProjectMcpServers`) |
| SH005 | A hook in a shared repository settings file runs a command on every teammate's machine |
| SH006 | MCP server tools run without asking (allow rules, Codex `approval_mode = "approve"`, Gemini `trust`) |
| SH007 | Shell commands are not confined by a sandbox |
| SH008 | Unrestricted network access from inside the sandbox |
| SH009 | Credential files the agent can read: cloud keys, SSH keys, registry tokens, `.env` files, agent logins |
| SH010 | Secret-named environment variables that agents inherit (names only) |
| SH011 | Write access outside the project, such as `~` added as a working directory |
| SH012 | An MCP server lets the agent send, move money, delete or change code **without asking**, for example "Claude Code can send email through 'gmail' without asking" |
| SH013 | The same, but each call asks you first. The prompt is the only check |
| SH014 | An enabled plugin runs hook commands |

Severity rises when an agent can act without asking, because then an injected instruction needs no help from you.

## What MCP servers can do

shrapnel never starts an MCP server, so it never sees a server's live tool list. It works out what a server can do from three sources, best first:

1. **A catalogue of checked servers.** For these, the tool names come from the vendor's own documentation:

    | Server | Matched by | Source |
    | --- | --- | --- |
    | Stripe | `mcp.stripe.com`, `@stripe/mcp` | [docs.stripe.com/mcp](https://docs.stripe.com/mcp) |
    | GitHub | `api.githubcopilot.com/mcp`, `github-mcp-server` | [github/github-mcp-server](https://github.com/github/github-mcp-server) |
    | Gmail (GongRzhe) | `server-gmail-autoauth-mcp` | [GongRzhe/Gmail-MCP-Server](https://github.com/GongRzhe/Gmail-MCP-Server) |

2. **Tool names in your own config.** These are allow, deny and ask rules such as `mcp__gmail__send_email`, Codex `enabled_tools`, `disabled_tools` and per-tool `approval_mode`, and Gemini `includeTools` and `excludeTools`.
3. **A guess from the server's name, URL or package.** For example, `gmail` suggests email and `slack` suggests messaging. Findings based on a guess say "probably" and say why.

Each capability is then checked against the agent's rules: it runs without asking, it asks first, or it is blocked. For example, this server can still draft email, but it can no longer send email or create forwarding filters:

```json
{
  "permissions": {
    "allow": ["mcp__gmail"],
    "deny": ["mcp__gmail__send_email", "mcp__gmail__create_filter*"]
  }
}
```

Codex decides per tool, using the server's own labels. `approve` never asks. `prompt` always asks. `auto` (the default) and `writes` ask for anything the server does not mark as read-only. With `approval_policy = "never"`, Codex approves every MCP call when there is no sandbox, and refuses calls that need approval when there is one. shrapnel cannot see the server's labels, so it treats a tool as read-only only when the catalogue or the tool name says so. To keep a Codex server but drop its sending tools:

```toml
[mcp_servers.gmail]
disabled_tools = ["send_email", "create_filter*"]
```

Tool names change, and the catalogue is small. Pull requests that add a server should link the page the tool names come from.

## What it reads

| Agent | Files | Coverage |
| --- | --- | --- |
| Claude Code | managed settings, `~/.claude/settings.json`, `.claude/settings.json`, `.claude/settings.local.json`, `~/.claude.json`, `.mcp.json`, `~/.claude/plugins/` | Permission mode, allow, ask and deny rules, additional directories, sandbox, network allowlist, hooks, MCP servers and their approval, `disabledMcpServers`, and enabled plugins with the MCP servers and hooks they add |
| Codex | `$CODEX_HOME/config.toml`, `.codex/config.toml`, `$CODEX_HOME/plugins/cache/` | Approval policy, sandbox mode or permission profile, writable roots, network, hooks, MCP servers and tool approval modes, and plugins with the MCP servers and hooks they add, including per-plugin server settings |
| Cursor | `~/.cursor/mcp.json`, `.cursor/mcp.json`, `~/.cursor/cli-config.json` | MCP servers and Cursor CLI allow rules. Editor auto-run settings are not read yet |
| Gemini CLI | `~/.gemini/settings.json`, `.gemini/settings.json` | MCP servers, `trust`, auto-accept and sandbox flags |
| VS Code | `.vscode/mcp.json` | MCP servers only |

Config formats follow each vendor's documentation as of December 2026. Agents change their formats often. If shrapnel misreads your setup, please open an issue.

## What it will not do

- **It never runs anything.** MCP servers are listed, not started. No network requests are made.
- **It never records secret values.** Credentials appear as a key name, a file path or `<redacted>`. Paths under your home folder are shown as `~` so a report can be shared without your username.
- **It does not judge intent.** shrapnel reports what an agent is allowed to do. It cannot tell whether an MCP server is malicious, and it does not scan tool descriptions or skills for injected text.
- **It sees configuration, not runtime.** It cannot see settings passed on the command line (`--dangerously-skip-permissions`, `--yolo`), server-managed policy fetched at login, claude.ai connectors that reach Claude Code from your account, or state held inside an app's database.
- **It does not list a server's live tools.** What a server can do comes from the catalogue, your rules or a guess, as described above.

## Development

```bash
python3 -m venv .venv
.venv/bin/pip install -e '.[dev]'
.venv/bin/pytest
```

Each agent has one reader in `src/shrapnel/agents/`. A reader returns an `AgentProfile` and adds findings to the scan context. Tests build a fake home folder and never touch yours.

## About

Built by [Mostly Harmless](https://github.com/mhl42), an AI security consultancy. Report a vulnerability as described in [SECURITY.md](SECURITY.md). MIT licensed.
