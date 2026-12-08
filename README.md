# shrapnel

**What could your AI coding agent hit if someone steered it?**

shrapnel reads the configuration of the coding agents on your machine (Claude Code, Codex, Cursor, Gemini CLI and VS Code) and writes a one-page blast radius report. The report covers what each agent may do without asking you, which shell sandbox confines it, where it can write, what network it can reach, which MCP servers and hooks it runs, and which credentials sit within its reach.

Prompt injection tests tell you whether a hidden instruction reaches your agent. shrapnel tells you how bad it would be if one did.

It runs locally, reads files only, and sends nothing anywhere.

## Quick start

Python 3.11 or later. No dependencies.

```bash
pipx install git+https://github.com/mhl42/shrapnel   # or: pip install -e . from a clone
cd ~/code/my-project
shrapnel scan                 # report for this project plus your user-level config
shrapnel scan --no-project    # user-level config only
shrapnel scan --format json -o today.json
shrapnel diff last-week.json today.json
shrapnel scan --fail-on high  # exit 1 in CI if anything high or critical turns up
```

## What a report looks like

An excerpt, from the test fixture in `tests/test_scan.py`:

```text
**15 findings** across 3 agents: 2 critical, 5 high, 7 medium, 1 low.

| Agent       | Approval          | Shell commands                       | Network      | MCP servers (auto-approved) |
| Claude Code | bypassPermissions | none: run with your full user rights | unrestricted | 2 (2) |
| Codex       | never             | danger-full-access: no sandbox       | unrestricted | 1 (1) |

### CRITICAL SH001: approval_policy is never and there is no sandbox
Codex runs any command with your full rights and never asks.

### HIGH SH009: 3 credential files are readable by an agent that can act without asking
Found: AWS access keys; SSH private key; project .env file.
```

The full report also lists every MCP server with the command or URL it runs (secrets redacted), every hook, every credential file found, and every config file read.

## Rules

| Rule | What it flags |
| --- | --- |
| SH001 | The agent acts without asking: Claude Code `bypassPermissions` or `auto`, Codex `approval_policy = "never"` |
| SH002 | A literal credential in an agent config file: MCP `env`, headers, URLs, OAuth client secrets |
| SH003 | An allow rule that approves arbitrary code or network use, such as `Bash`, `Bash(curl:*)`, `Bash(python *)`, or Cursor `Shell(*)` |
| SH004 | A repository can start MCP servers without review (`enableAllProjectMcpServers`) |
| SH005 | A hook in a shared repository settings file runs a command on every teammate's machine |
| SH006 | MCP server tools run without asking (allow rules, Codex `approval_mode = "auto"`, Gemini `trust`) |
| SH007 | Shell commands are not confined by a sandbox |
| SH008 | Unrestricted network access from inside the sandbox |
| SH009 | Credential files the agent can read: cloud keys, SSH keys, registry tokens, `.env` files, agent logins |
| SH010 | Secret-named environment variables that agents inherit (names only) |
| SH011 | Write access outside the project, such as `~` added as a working directory |

Severity rises when an agent can act without asking, because then an injected instruction needs no help from you.

## What it reads

| Agent | Files | Coverage |
| --- | --- | --- |
| Claude Code | managed settings, `~/.claude/settings.json`, `.claude/settings.json`, `.claude/settings.local.json`, `~/.claude.json`, `.mcp.json` | Permission mode, allow rules, additional directories, sandbox, network allowlist, hooks, MCP servers and their approval |
| Codex | `$CODEX_HOME/config.toml`, `.codex/config.toml` | Approval policy, sandbox mode or permission profile, writable roots, network, hooks, MCP servers and tool approval modes |
| Cursor | `~/.cursor/mcp.json`, `.cursor/mcp.json`, `~/.cursor/cli-config.json` | MCP servers and Cursor CLI allow rules. Editor auto-run settings are not read yet |
| Gemini CLI | `~/.gemini/settings.json`, `.gemini/settings.json` | MCP servers, `trust`, auto-accept and sandbox flags |
| VS Code | `.vscode/mcp.json` | MCP servers only |

Config formats follow each vendor's documentation as of December 2026. Agents change their formats often. If shrapnel misreads your setup, please open an issue.

## What it will not do

- **It never runs anything.** MCP servers are listed, not started. No network requests are made.
- **It never records secret values.** Credentials appear as a key name, a file path or `<redacted>`. Paths under your home folder are shown as `~` so a report can be shared without your username.
- **It does not judge intent.** shrapnel reports what an agent is allowed to do. It cannot tell whether an MCP server is malicious, and it does not scan tool descriptions or skills for injected text.
- **It sees configuration, not runtime.** Settings passed on the command line (`--dangerously-skip-permissions`, `--yolo`), server-managed policy fetched at login, and state held inside an app's database are invisible to it.

## Development

```bash
python3 -m venv .venv
.venv/bin/pip install -e '.[dev]'
.venv/bin/pytest
```

Each agent has one reader in `src/shrapnel/agents/`. A reader returns an `AgentProfile` and adds findings to the scan context. Tests build a fake home folder and never touch yours.

## About

Built by [Mostly Harmless](https://github.com/mhl42), an AI security consultancy. Report a vulnerability as described in [SECURITY.md](SECURITY.md). MIT licensed.
