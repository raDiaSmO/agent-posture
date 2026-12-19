# agent-posture rules

What agent-posture checks, how it weighs what it finds, and which files it reads. The
[README](README.md) covers usage and safety.

**high**: code execution or a secret. **medium**: a path to one. **low**: worth a look.
**info**: a command your configuration runs, listed so you know it is there.

| ID | Severity | Finding |
|---|---|---|
| CC01 | high | Permission prompts are bypassed |
| CC02 | medium | Auto mode approves commands without you |
| CC03 | high | Every project MCP server is approved automatically |
| CC04 | medium | Agent gets your whole home directory or filesystem |
| CC05 | medium | Agent sandbox is turned off |
| PR01 | high | Any shell command runs without asking |
| PR02 | high | Rule lets arbitrary code run without asking |
| PR03 | medium | Rule allows network requests without asking |
| PR04 | medium | Rule allows package installs without asking |
| PR05 | medium | Rule allows deleting files without asking |
| PR06 | medium | Rule allows edits outside the project without asking |
| PR07 | low | Rule allows reads outside the project without asking |
| PR08 | low | Every tool of an MCP server runs without asking |
| MC01 | medium | MCP server package is not pinned |
| MC02 | medium | MCP server image is not pinned |
| MC03 | high | MCP server container has host-level access |
| MC04 | medium | MCP server starts through an inline shell script |
| MC05 | medium | Remote MCP server over plain HTTP |
| MC06 | medium | MCP server gets your whole home directory or filesystem |
| MC07 | medium | MCP server tools run without confirmation |
| MC08 | low | Repository defines an MCP server |
| MC09 | medium | Tool description points the agent to secret files |
| CM01 | info | Configuration runs a command |
| CM02 | high | Command downloads and runs code |
| CM03 | high | Command runs a file others can modify |
| CM04 | medium | Hook sends session data to a URL |
| CM05 | medium | Skill or command runs a shell command when it loads |
| SE01 | high | Plaintext secret |
| EV01 | high | Repository sets a variable that runs code or redirects traffic |
| EV02 | high | TLS certificate checks are turned off |
| PL01 | medium | Repository adds a plugin marketplace or enables plugins |
| PL02 | medium | Plugin executable shadows a common command |
| PL03 | medium | Compiled binary in a skill or plugin |
| TX01 | high | Invisible or direction-changing characters |
| TX02 | low | HTML comment in instructions |
| TX03 | medium | Text tells the agent to keep something from you |
| FS01 | high | Configuration is writable by other users |
| FS02 | low | File could not be checked |

## How findings are weighed

Where a line comes from changes its weight. A hook in a repository's `.claude/settings.json`
is a stranger's command on your machine (medium); the same hook in your own settings is an
inventory line (info).

Permission rules follow Claude Code's order, deny then ask then allow: an allow rule that a
deny or ask rule fully covers is not reported. A rule is flagged when it reaches further than
it looks: `Bash(git:*)` also allows `git -c core.pager=...`, and
`Bash(curl https://api.example.com/*)` lets curl add any other URL. Commands Claude Code
unwraps before matching (`timeout`, `nohup`...) or always prompts for (`find -exec`, `watch`)
are not flagged.

An MCP server's tool, prompt and parameter descriptions are text the agent reads and follows.
In a server's source they get the hidden-text checks (TX01, TX03), and MC09 flags one that
names secret files such as `~/.ssh` or `mcp.json`: high when it also tells the agent what to
do first, the pattern of tool poisoning.

SE01 reads configuration values field by field, the commands that hooks and helpers run
included, and also finds tokens (GitHub, Anthropic, AWS, Slack and others) pasted into
instructions, skills, `.env` files and code. In a command it also knows the passwords that
`curl -u`, `mysql -p` and `sshpass -p` take. Phrases are matched after invisible characters
are removed and look-alike letters are folded (NFKC), so a full-width letter or a zero-width
space inside a word does not let a phrase slip through.

FS02 is high when the agent loads the file or folder it could not check: configuration,
instructions, skills, commands, subagents, and every file of a skill or plugin. That holds
whatever stopped the check, a limit or a link out of the path included, so a file padded past a
limit, or a skill folder that links outside the scanned path, still fails `--fail-on high`.
Elsewhere FS02 is low, and a limit is a warning.

## What it reads

| Agent | Files |
|---|---|
| Claude Code | `~/.claude/settings.json`, `~/.claude.json`, managed settings, skills, commands, subagents, `CLAUDE.md`, installed plugins |
| Claude Code, per project | `.claude/settings.json`, `.claude/settings.local.json`, `.mcp.json`, `.claude/` skills, commands and subagents |
| Codex CLI | `~/.codex/config.toml`, `.codex/config.toml`: approvals, sandbox, `notify`, MCP servers, profiles |
| Cursor, VS Code, Claude Desktop, Windsurf, Copilot CLI, Gemini CLI | user and project MCP configuration, and Cursor's hooks (`~/.cursor/hooks.json`, `.cursor/hooks.json`) |
| Instructions | `CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `.cursorrules`, `.cursor/rules/`, `.github/copilot-instructions.md` |
| Any project given as PATH | everything above, plus anywhere inside it: skills, plugins, agent and command files, and MCP server source |

Claude Code gets the deepest checks. For other agents it reads MCP servers, Cursor's hooks,
agent files and instructions.

With no argument, projects are the folders listed in `~/.claude.json`, that is, where you have
run Claude Code. Paths follow `CLAUDE_CONFIG_DIR`, `CODEX_HOME`, `COPILOT_HOME`,
`XDG_CONFIG_HOME` and `APPDATA`.

A directory given as PATH is read as a skill if it holds `SKILL.md`, as a plugin if it holds
`.claude-plugin/plugin.json`, and as a project otherwise. In a project, a Markdown file counts
as an agent or command when its frontmatter says so (`permissionMode`, `tools`,
`allowed-tools`, `hooks`, or `name` and `description`) or when it sits in an `agents/` or
`commands/` folder; other Markdown, such as documentation, is left alone. Python, JavaScript
and TypeScript files count as MCP server source when they import an MCP SDK (`mcp`,
`fastmcp`, `@modelcontextprotocol/sdk`). Python is parsed with `ast`, which reads code without
running it.

## Limits

A file larger than 2 MB is not read. An audit reads at most 20,000 files and 256 MB and judges
at most 5,000 permission rules, and each folder walk stops after 5,000 files or 12 folder
levels, so a hostile project cannot make it slow. In a project, the search for skills, agent
files and MCP server source anywhere below stops at these limits with a warning; the
configuration an agent loads from its usual places is always read first.
