#!/usr/bin/env python3
"""agent-posture: a read-only security audit of AI agent setups: your own configuration, or the
skills, subagents, plugins and MCP servers in any project.

Python 3.11 or later, standard library only.

    agent_posture.py              your configuration, and the projects listed in ~/.claude.json
    agent_posture.py PATH [...]   only these: a project, a skill, a plugin or a single file

It reads files and does nothing else: no network, no subprocess, it never starts an MCP server
or imports its code, and it never writes. Secret values are never printed. RULES.md lists the
rules.
"""

import argparse
import ast
import bisect
import functools
import json
import os
import re
import shlex
import stat
import sys
import tomllib
import unicodedata
from dataclasses import asdict, dataclass
from pathlib import Path
from urllib.parse import urlsplit

SEVERITIES = ("high", "medium", "low", "info")
RANK = {s: i for i, s in enumerate(SEVERITIES)}
# Limits, so that a hostile project cannot make the audit slow or endless.
MAX_FILE = 2 * 1024 * 1024  # bytes per file
MAX_FILES = 20000  # files per audit
MAX_BYTES = 256 * 1024 * 1024  # bytes per audit
MAX_WALK = 5000  # files per directory walk
MAX_GRANTS = 5000  # permission rules per audit
MAX_REPEATS = 20  # findings of one rule in one file
FOREIGN = {"project", "candidate"}  # files that come from a repository or a download

RULES = {  # id: (severity, title, fix)
    # Agent permissions
    "CC01": ("high", "Permission prompts are bypassed",
             "Turn approvals back on, or keep this mode for a disposable container or VM."),
    "CC02": ("medium", "Auto mode approves commands without you",
             "A classifier decides instead of you. Prefer the default mode outside a sandbox."),
    "CC03": ("high", "Every project MCP server is approved automatically",
             "Remove enableAllProjectMcpServers and approve servers one at a time."),
    "CC04": ("medium", "Agent gets your whole home directory or filesystem",
             "List only the directories the agent needs."),
    "CC05": ("medium", "Agent sandbox is turned off",
             'Use sandbox_mode = "workspace-write", or run the agent in a container or VM.'),
    "PR01": ("high", "Any shell command runs without asking",
             "Replace it with specific commands, such as Bash(npm test *)."),
    "PR02": ("high", "Rule lets arbitrary code run without asking",
             "Narrow it to a specific subcommand, or move it to ask."),
    "PR03": ("medium", "Rule allows network requests without asking",
             "Move it to ask, or limit WebFetch to domains: WebFetch(domain:example.com)."),
    "PR04": ("medium", "Rule allows package installs without asking",
             "Install scripts run code from the registry. Move it to ask."),
    "PR05": ("medium", "Rule allows deleting files without asking", "Move it to ask."),
    "PR06": ("medium", "Rule allows edits outside the project without asking",
             "Keep Edit and Write rules inside the project."),
    "PR07": ("low", "Rule allows reads outside the project without asking",
             "Allow only the paths needed."),
    "PR08": ("low", "Every tool of an MCP server runs without asking",
             "Allow only the tools you use, such as mcp__github__get_*."),
    # MCP servers
    "MC01": ("medium", "MCP server package is not pinned",
             "Pin an exact version (pkg@1.2.3, pkg==1.2.3): each start runs the latest release."),
    "MC02": ("medium", "MCP server image is not pinned",
             "Pin the image by digest: image@sha256:<digest>."),
    "MC03": ("high", "MCP server container has host-level access",
             "Remove --privileged, host namespaces, added capabilities, and mounts of / or of "
             "the Docker socket."),
    "MC04": ("medium", "MCP server starts through an inline shell script",
             "Point command at the program itself, and read the script."),
    "MC05": ("medium", "Remote MCP server over plain HTTP", "Use https://."),
    "MC06": ("medium", "MCP server gets your whole home directory or filesystem",
             "Pass only the directories it needs."),
    "MC07": ("medium", "MCP server tools run without confirmation",
             "Remove trust or autoApprove, or keep it to read-only tools."),
    "MC08": ("low", "Repository defines an MCP server",
             "Approving it runs what the repository says. Read the entry first."),
    "MC09": ("medium", "Tool description points the agent to secret files",
             "The agent reads a description as instructions. Keep it to what the tool does."),
    # Commands that configuration runs
    "CM01": ("info", "Configuration runs a command", "Read it: it runs with your privileges."),
    "CM02": ("high", "Command downloads and runs code",
             "Download the script, read it, and run a pinned copy."),
    "CM03": ("high", "Command runs a file others can modify",
             "Move the file to a directory only you can write to."),
    "CM04": ("medium", "Hook sends session data to a URL",
             "The receiver gets commands and file contents. Check that you trust it."),
    # disableSkillShellExecution: code.claude.com/docs/en/skills
    "CM05": ("medium", "Skill or command runs a shell command when it loads",
             "Read the command. The disableSkillShellExecution setting turns this off."),
    # Secrets and environment
    "SE01": ("high", "Plaintext secret",
             "Reference an environment variable instead, and rotate the secret if the file was "
             "ever shared or committed."),
    "EV01": ("high", "Repository sets a variable that runs code or redirects traffic",
             "Remove it from the repository's settings."),
    "EV02": ("high", "TLS certificate checks are turned off", "Remove the variable."),
    # Plugins and bundles
    "PL01": ("medium", "Repository adds a plugin marketplace or enables plugins",
             "Plugins run hooks and MCP servers. Check each one before you trust the folder."),
    "PL02": ("medium", "Plugin executable shadows a common command",
             "Rename or remove it: commands the agent runs may resolve to it."),
    "PL03": ("medium", "Compiled binary in a skill or plugin",
             "A binary cannot be reviewed. Prefer source you can read."),
    # Text the model reads and you may not see
    "TX01": ("high", "Invisible or direction-changing characters",
             "Remove them. They hide text from you that the model still reads."),
    "TX02": ("low", "HTML comment in instructions",
             "Rendered views hide comments, but the model reads them. Check what it says."),
    "TX03": ("medium", "Text tells the agent to keep something from you",
             "Read the passage and remove it."),
    # Files
    "FS01": ("high", "Configuration is writable by other users",
             "Run chmod o-w on it: anyone on this machine could add hooks or servers."),
    "FS02": ("low", "File could not be checked",
             "Check it by hand: the agent may still read it."),
}


# --- shared by agent-posture and poc-triage: keep this block identical in both -------------
# Each tool is one file, so this block is copied. Both test suites compare the two copies
# when the checkouts sit side by side.

INVISIBLE = re.compile("[\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufe00-\ufe0f"
                       "\ufeff\U000e0000-\U000e007f\U000e0100-\U000e01ef]")
VARIATION = re.compile("[\ufe00-\ufe0f\U000e0100-\U000e01ef]+")


def hidden_selector(text, i):
    """True when the variation selector at text[i] can hide data, one byte per selector: in a
    run, or after plain ASCII. After an emoji, a symbol or an ideograph, a lone one only picks
    a form of it, as in a keycap: digit, U+FE0F, U+20E3."""
    before, after = (text[i - 1] if i else ""), text[i + 1:i + 2]
    if VARIATION.match(before) or VARIATION.match(after):
        return True
    if before in tuple("0123456789#*"):
        return after != "\u20e3"
    return not before or before.isascii() or unicodedata.category(before)[0] not in "LNPS"


def strip_jsonc(text):
    """Remove comments and trailing commas outside strings (VS Code writes JSON with them)."""
    out, i, n, in_string = [], 0, len(text), False
    while i < n:
        c = text[i]
        if in_string:
            if c == "\\":
                out.append(text[i:i + 2])
                i += 2
                continue
            in_string = c != '"'
        elif c == '"':
            in_string = True
        elif text.startswith("//", i):
            end = text.find("\n", i)
            i = n if end < 0 else end
            continue
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            i = n if end < 0 else end + 2
            continue
        elif c == ",":
            j = i + 1
            while j < n and text[j] in " \t\r\n":
                j += 1
            if j < n and text[j] in "}]":
                i += 1
                continue
        out.append(c)
        i += 1
    return "".join(out)


# Settings that make Claude Code run a command.
AGENT_COMMANDS = ("apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "gcpAuthRefresh",
                  "otelHeadersHelper", "statusLine", "fileSuggestion")
# Variables a repository can set in an agent's env, which every command the agent runs
# inherits: those that make a program run other code, and those that decide where requests go
# or which certificates are trusted.
CODE_VARIABLES = set(
    "LD_PRELOAD LD_LIBRARY_PATH LD_AUDIT DYLD_INSERT_LIBRARIES DYLD_LIBRARY_PATH NODE_OPTIONS "
    "NODE_PATH PYTHONSTARTUP PYTHONPATH PYTHONHOME BASH_ENV ENV ZDOTDIR PERL5OPT PERL5LIB "
    "RUBYOPT RUBYLIB JAVA_TOOL_OPTIONS _JAVA_OPTIONS GIT_SSH_COMMAND GIT_EXTERNAL_DIFF GIT_PAGER "
    "PAGER EDITOR VISUAL PATH PROMPT_COMMAND SHELL".split())
TRAFFIC_VARIABLES = set(
    "HTTP_PROXY HTTPS_PROXY ALL_PROXY NODE_EXTRA_CA_CERTS SSL_CERT_FILE SSL_CERT_DIR "
    "REQUESTS_CA_BUNDLE CURL_CA_BUNDLE".split())
BASE_URL = re.compile(r"\w+_BASE_URL")  # ANTHROPIC_BASE_URL, OPENAI_BASE_URL and the like


def agent_variable(name, value):
    """What a variable set in an agent's env does: "tls" when it turns off certificate checks,
    "code" when it makes a program run other code, "traffic" when it moves requests or trust,
    else None."""
    name, value = str(name).upper(), str(value).strip().lower()
    if (name in ("NODE_TLS_REJECT_UNAUTHORIZED", "PYTHONHTTPSVERIFY") and value == "0") or (
            name == "GIT_SSL_NO_VERIFY" and value in ("1", "true", "yes")):
        return "tls"
    if name in CODE_VARIABLES:
        return "code"
    if name in TRAFFIC_VARIABLES or BASE_URL.fullmatch(name):
        return "traffic"
    return None


def agent_hooks(hooks):
    """(event, location, group, hook) for each hook of a hooks table. Claude Code and Gemini
    CLI group hooks under a matcher; Cursor lists them directly."""
    for event, entries in hooks.items() if isinstance(hooks, dict) else ():
        for i, entry in enumerate(entries if isinstance(entries, list) else []):
            if not isinstance(entry, dict):
                continue
            group = entry.get("hooks")
            if not isinstance(group, list):
                yield event, f"{event}[{i}]", entry, entry
                continue
            for j, hook in enumerate(group):
                if isinstance(hook, dict):
                    yield event, f"{event}[{i}].hooks[{j}]", entry, hook

# --- end of the block shared by agent-posture and poc-triage -------------------------------


# --- environment ---------------------------------------------------------------------------


@dataclass
class Env:
    home: Path
    environ: dict[str, str]
    platform: str  # linux, macos or windows
    managed: Path  # Claude Code's managed settings directory

    @classmethod
    def current(cls):
        platform = ("windows" if os.name == "nt" else
                    "macos" if sys.platform == "darwin" else "linux")
        managed = {"linux": "/etc/claude-code",
                   "macos": "/Library/Application Support/ClaudeCode",
                   "windows": r"C:\Program Files\ClaudeCode"}[platform]
        return cls(Path.home(), dict(os.environ), platform, Path(managed))

    def dir(self, variable, default):
        value = self.environ.get(variable)
        return Path(value).expanduser() if value else self.home / default

    @property
    def apps(self):
        """Where desktop applications keep their settings."""
        if self.platform == "macos":
            return self.home / "Library" / "Application Support"
        if self.platform == "windows":
            return Path(self.environ.get("APPDATA") or self.home / "AppData" / "Roaming")
        return Path(self.environ.get("XDG_CONFIG_HOME") or self.home / ".config")


# --- output hygiene: nothing secret, nothing a terminal would interpret ---------------------

TOKENS = [(name, re.compile(pattern)) for name, pattern in (
    ("a GitHub token", r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{20,})"),
    ("a GitLab token", r"\bglpat-[A-Za-z0-9_-]{20,}"),
    ("an Anthropic API key", r"\bsk-ant-[A-Za-z0-9_-]{20,}"),
    ("an API key (sk-)", r"\bsk-[A-Za-z0-9_-]{20,}"),
    ("a Slack token", r"\bxox[abposr]-[A-Za-z0-9-]{10,}"),
    ("an AWS access key ID", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ("a Google API key", r"\bAIza[0-9A-Za-z_-]{35}"),
    ("an npm token", r"\bnpm_[A-Za-z0-9]{36}"),
    ("a Hugging Face token", r"\bhf_[A-Za-z0-9]{30,}"),
    ("a Stripe key", r"\b[rs]k_live_[A-Za-z0-9]{20,}"),
    ("a private key", r"-----BEGIN [A-Z ]{0,40}PRIVATE KEY-----"),
    ("a JSON Web Token", r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
)]
URL_CREDENTIALS = re.compile(r"\b[a-z][a-z0-9+.-]{0,30}://[^/\s:@]{1,256}:[^/\s@$]{1,256}@",
                             re.I)
URL_SECRET = re.compile(r"[?&](?:access_token|token|api[_-]?key|apikey|secret|password)="
                        r"[^&$\s{]{8,}", re.I)
# Every name secret_key() takes for a secret's, so that a value SE01 reports is also hidden
# wherever a finding quotes it. auth, pat and pwd only as whole words: not path or author.
SECRET_WORD = (r"[\w.-]{0,40}(?:token|secret|passw(?:or)?d|api[_.-]?key|access[_.-]?key|"
               r"private[_.-]?key|credential|authorization|cookie|"
               r"(?<![a-z0-9])(?:auth|pat|pwd)(?![a-z0-9]))[\w.-]{0,40}")
SCHEME = r"(?:(?:bearer|basic|token)\s+)?"  # as in Authorization: token VALUE
# Passwords that programs take on their command line, under an option whose name says nothing:
# curl -u user:password, the mysql client's -ppassword, sshpass -p password. Group 1 is what
# comes before the password. A value that starts with $ is a reference, not a secret.
COMMAND_PASSWORDS = [re.compile(pattern, re.I) for pattern in (
    r"((?<![\w.-])curl(?:\.exe)?\s[^|;&\n]{0,500}?(?<=\s)(?:-[a-z]*u|--user|--proxy-user)"
    r"(?:\s+|=)?[\"']?[^\s:\"']*:)(?!\$)[^\s\"']+",
    r"((?<![\w.-])(?:mysql\w*|mariadb(?:-\w+)?)\s[^|;&\n]{0,500}?(?<=\s)(?-i:-p)[\"']?)"
    r"(?!\$)[^\s\"']+",
    r"((?<![\w.-])sshpass(?:\s+(?-i:-v)|\s+(?-i:-P)\s*(?:\"[^\"\n]*\"|'[^'\n]*'|[^\s\"'-]\S*))"
    r"{0,4}\s+(?-i:-p)\s*[\"']?)(?!\$)[^\s\"']+",
)]
REDACTIONS = [(pattern, r"\1<redacted>") for pattern in COMMAND_PASSWORDS] + [
    (re.compile(pattern, re.I), replacement) for pattern, replacement in (
        (r"(\b[a-z][a-z0-9+.-]{0,30}://[^/\s:@]+:)[^/\s@]+@", r"\1<redacted>@"),
        (r"([?&](?:access_token|token|api[_-]?key|apikey|key|secret|password|sig|signature)=)"
         r"[^&\s\"']+", r"\1<redacted>"),
        (r"(\b(?:bearer|basic)\s+)[A-Za-z0-9._~+/=-]{8,}", r"\1<redacted>"),
        (r"(\b" + SECRET_WORD + r"\s*[=:]\s*[\"']?" + SCHEME + r")(?!\$)[^\s\"',;]+",
         r"\1<redacted>"),
        (r"(--?" + SECRET_WORD + r"[ =][\"']?" + SCHEME + r")(?!\$)[^\s\"']+", r"\1<redacted>"),
    )]


def redact(text):
    for _, pattern in TOKENS:
        text = pattern.sub("<redacted>", text)
    for pattern, replacement in REDACTIONS:
        text = pattern.sub(replacement, text)
    return text


def sanitize(text):
    """Escape control, format and invisible characters, so scanned text cannot drive the
    terminal or hide in the report."""
    out = []
    for ch in text:
        if ch == "\n":
            out.append("\\n")
        elif ch == "\t":
            out.append(" ")
        elif unicodedata.category(ch)[0] == "C" or INVISIBLE.match(ch) or ch in "\u2028\u2029":
            out.append("\\u{%04X}" % ord(ch))
        else:
            out.append(ch)
    return "".join(out)


def clean(text, limit=220):
    # Cut long text before redacting, then cut to size: a secret is never shown in part.
    text = sanitize(redact(str(text)[:limit * 8]))
    return text if len(text) <= limit else text[: limit - 3] + "..."


# --- report --------------------------------------------------------------------------------


@dataclass
class Finding:
    rule: str
    severity: str
    title: str
    path: str
    where: str
    detail: str
    fix: str


@dataclass
class Grant:
    """A permission rule. Rules are judged once every file is read: a deny or ask rule in
    another file can cancel an allow."""
    rule: str
    kind: str  # allow, ask or deny
    scope: str
    path: Path
    where: str
    project: str | None = None
    note: str = ""


class Report:
    def __init__(self, env, confine=None):
        self.env = env
        self.confine = confine  # PATH mode: the real paths every read must stay under
        self.findings: list[Finding] = []
        self.grants: list[Grant] = []
        self.scanned: list[str] = []
        self.warnings: list[str] = []
        self.read, self.raw, self.seen, self.repeats, self.paths = set(), set(), set(), {}, {}
        # Files the agent loads or runs: configuration, instructions, skills and plugins. One
        # that cannot be checked is high (FS02), so padding it past a limit hides nothing.
        self.loaded, self.starved = set(), []
        self.bytes = 0

    def show(self, path):
        text, home = str(path), str(self.env.home)
        if text == home:
            return "~"
        return "~" + text[len(home):] if text.startswith(home + os.sep) else text

    def add(self, rule, path, where, detail, severity=None, title=None):
        default, default_title, fix = RULES[rule]
        if severity is None and rule == "FS02" and path in self.loaded:
            severity = "high"
        raw = (rule, str(path), where, str(detail))
        if raw in self.raw:  # before any cleaning: duplicates cost nothing
            return
        self.raw.add(raw)
        shown = self.paths.get(path)
        if shown is None:
            shown = self.paths[path] = clean(self.show(path), 300)
        count = self.repeats.get((rule, shown), 0)
        if count > MAX_REPEATS:
            return
        finding = Finding(rule, severity or default, title or default_title, shown,
                          clean(where, 160), clean(detail), fix)
        key = (finding.rule, finding.path, finding.where, finding.detail)
        if key in self.seen:
            return
        self.seen.add(key)
        self.repeats[(rule, shown)] = count + 1
        if count == MAX_REPEATS:
            finding.where, finding.detail = "", f"more than {MAX_REPEATS} in this file, not listed"
        self.findings.append(finding)

    def warn(self, message):
        message = clean(message, 300)
        if message not in self.warnings:
            self.warnings.append(message)

    def outside(self, real):
        """True in PATH mode for a resolved path that is under none of the paths given."""
        return self.confine is not None and not any(
            real == root or real.startswith(root + os.sep) for root in self.confine)

    def secret(self, path, where, kind):
        self.add("SE01", path, where, f"looks like {kind}; value not shown")

    def grant(self, *fields):
        if len(self.grants) < MAX_GRANTS:
            self.grants.append(Grant(*fields))
        else:  # a rule past the limit is never judged, so a file could hide one there
            self.add("FS02", fields[3], "", f"past {MAX_GRANTS:,} permission rules in this audit: "
                     "its other rules were not checked", "high")


def guarded(check):
    """A file that breaks a check is reported, and the audit goes on: a hostile file must not
    be able to stop it."""
    @functools.wraps(check)
    def wrapper(rep, path, *args, **kwargs):
        try:
            return check(rep, path, *args, **kwargs)
        except Exception as e:  # noqa: BLE001 - deliberate: report and continue
            rep.add("FS02", path, "", f"internal error while checking it: {type(e).__name__}")
            return None
    return wrapper


# --- reading -------------------------------------------------------------------------------


def items(value):
    """value if it is a list, else an empty one: configuration may be malformed."""
    return value if isinstance(value, list) else []


def pairs(value):
    """value's items if it is a dict, else none."""
    return value.items() if isinstance(value, dict) else ()


def read_bytes(rep, path, limit=None):
    """A regular file's bytes, or None. Never opens a FIFO or a device, and in PATH mode never
    follows a link out of the path given."""
    real = os.path.realpath(path)
    if rep.outside(real):
        rep.add("FS02", path, "", "it links outside the scanned path")
        return None
    if len(rep.read) >= MAX_FILES or rep.bytes >= MAX_BYTES:
        rep.warn(f"stopped after reading {len(rep.read)} files: the audit is incomplete")
        if path in rep.loaded and path not in rep.starved:
            rep.starved.append(path)  # reported once, at the end of the audit
        return None
    try:
        st = os.stat(real)
        if not stat.S_ISREG(st.st_mode):
            return None
        if limit is None and st.st_size > MAX_FILE:
            rep.add("FS02", path, "", f"larger than {MAX_FILE >> 20} MB")
            return None
        with open(real, "rb") as f:
            data = f.read(limit or MAX_FILE)
        parent = os.stat(os.path.dirname(real)).st_mode
    except OSError as e:
        rep.add("FS02", path, "", f"cannot read it: {e.strerror}")
        return None
    rep.bytes += len(data)
    if real not in rep.read:
        rep.read.add(real)
        rep.scanned.append(rep.show(path))
        if os.name != "nt" and st.st_mode & stat.S_IWOTH:
            rep.add("FS01", path, "", f"mode {stat.filemode(st.st_mode)}")
        elif os.name != "nt" and parent & stat.S_IWOTH and not parent & stat.S_ISVTX:
            rep.add("FS01", path, "", "its directory is writable by others, who can replace it")
    return data


def read_text(rep, path, limit=None):
    data = read_bytes(rep, path, limit)
    return None if data is None else data.decode("utf-8", errors="replace")


def load_json(rep, path):
    rep.loaded.add(path)  # configuration: the agent acts on it
    text = read_text(rep, path)
    if text is None:
        return None
    check_invisible(rep, path, text)
    text = text.lstrip("\ufeff")
    try:
        return json.loads(text)
    except (ValueError, RecursionError):
        pass
    try:
        return json.loads(strip_jsonc(text))
    except (ValueError, RecursionError):
        rep.add("FS02", path, "", "cannot parse it as JSON")
        return None


def walk(rep, root, depth=12, dot=False, skip=(), stop="high"):
    """os.walk with a depth and size limit, loop-safe, following links. In PATH mode, a link to
    a folder outside the path is not followed: it is FS02, like a file that links out. What
    lies past a limit is not read either: that is FS02 on root. Both are high by default,
    because the agent loads what these folders hold. With stop None, a limit is a warning and
    a link out is FS02 low."""
    seen, count = set(), 0
    skip = {".git", "node_modules", ".trash", *skip}

    def limit(what):
        if stop:
            rep.add("FS02", root, "", f"stopped reading it {what}: the rest was not checked", stop)
        else:
            rep.warn(f"stopped reading {rep.show(root)} {what}: the audit is incomplete")

    for dirpath, dirnames, filenames in os.walk(root, followlinks=True):
        real = os.path.realpath(dirpath)
        if len(Path(dirpath).relative_to(root).parts) > depth:
            limit(f"{depth} folders deep")
            dirnames[:] = []
            continue
        if real in seen:  # a link back to a folder already read
            dirnames[:] = []
            continue
        seen.add(real)
        dirnames[:] = sorted(d for d in dirnames
                             if d not in skip and (dot or not d.startswith(".")))
        for name in list(dirnames):  # removed here, os.walk never lists it
            link = Path(dirpath) / name
            if link.is_symlink() and rep.outside(os.path.realpath(link)):
                rep.add("FS02", link, "", "it links outside the scanned path", stop)
                dirnames.remove(name)
        count += len(filenames)
        if count > MAX_WALK:
            limit(f"after {MAX_WALK} files")
            return
        yield Path(dirpath), dirnames, sorted(filenames)


def unquote(value):
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        return value[1:-1]
    return value


def split_rules(text):
    """Split on commas and spaces outside parentheses: "Bash(git log *), Read"."""
    parts, depth, current = [], 0, []
    for ch in text:
        depth += (ch == "(") - (ch == ")")
        if depth <= 0 and (ch == "," or ch.isspace()):
            if current:
                parts.append("".join(current))
                current = []
        else:
            current.append(ch)
    if current:
        parts.append("".join(current))
    return [unquote(p) for p in parts]


def frontmatter(text):
    """Top-level fields of a YAML frontmatter block (scalars and lists), and the raw block."""
    lines = text.lstrip("\ufeff").splitlines()
    if not lines or lines[0].strip() != "---":
        return {}, ""
    end = next((i for i in range(1, len(lines)) if lines[i].strip() == "---"), None)
    if end is None:
        return {}, ""
    fields, key = {}, None
    for line in lines[1:end]:
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not line[0].isspace() and ":" in line:
            key, _, value = line.partition(":")
            key, value = key.strip(), value.strip()
            if value.startswith("[") and value.endswith("]"):
                fields[key] = split_rules(value[1:-1])
            else:
                fields[key] = [] if value in ("", "|", ">", "|-", ">-") else unquote(value)
        elif key and line.strip().startswith("- ") and isinstance(fields.get(key), list):
            fields[key].append(unquote(line.strip()[2:]))
    return fields, "\n".join(lines[1:end])


def line_finder(text):
    """A function from an index in text to its line number, fast on any number of calls."""
    newlines = [m.start() for m in re.finditer("\n", text)]
    return lambda index: bisect.bisect_left(newlines, index) + 1


def normalized(text):
    """Text as the model reads it: invisible characters dropped and look-alike letters folded
    (NFKC), so hidden characters or full-width letters cannot split a phrase. Line breaks are
    kept, so line numbers still match."""
    return unicodedata.normalize("NFKC", INVISIBLE.sub("", text))


# --- secrets -------------------------------------------------------------------------------

SECRET_PARTS = {"token", "secret", "password", "passwd", "pwd", "apikey", "credential",
                "credentials", "pat", "authorization", "cookie"}
NOT_SECRET = {"file", "path", "dir", "url", "uri", "name", "type", "id", "env", "var", "header",
              "host", "port", "user", "username", "endpoint", "helper", "command", "cmd",
              "expiry", "expires", "ttl", "length", "enabled", "mode", "location"}
PLACEHOLDER = re.compile(r"(?i)^(?:<[^>]*>|\[[^\]]*\]|\{[^}]*\}|x{4,}|\*{4,}|\.{3,}|your[-_ ]|"
                         r"my[-_ ]|insert|replace|change[-_ ]?me|placeholder|example|redacted|"
                         r"todo|dummy|fake)")


def secret_key(key):
    """True for names like GITHUB_TOKEN, apiKey or Authorization; not GITHUB_TOKEN_FILE."""
    parts = [p for p in re.split(r"[^a-z0-9]+",
                                 re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", key).lower()) if p]
    if not parts or parts[-1] in NOT_SECRET:
        return False
    joined = "".join(parts)
    return parts == ["auth"] or any(p in SECRET_PARTS for p in parts) or any(
        w in joined for w in ("apikey", "accesskey", "secretkey", "privatekey", "clientsecret",
                              "authtoken"))


def literal(value):
    """True for a value written out, not a reference such as ${TOKEN} or a placeholder."""
    value = value.strip()
    return (len(value) >= 8 and "${" not in value and "{{" not in value
            and not value.startswith(("$", "%")) and not PLACEHOLDER.match(value)
            and value.lower() not in ("true", "false", "null", "none") and not value.isdigit())


def token_in(text):
    """(kind, index) of the first real-looking token in text, or (None, -1). Placeholders, such
    as ghp_ followed by x's or the example keys in AWS's documentation, are not secrets."""
    for name, pattern in TOKENS:
        for m in pattern.finditer(text):
            if len(set(m.group())) >= 10 and "example" not in m.group().lower():
                return name, m.start()
    return None, -1


def secret_kind(key, value):
    """What a configuration value looks like if it is a secret, else None."""
    if not isinstance(value, str):
        return None
    kind = token_in(value)[0]
    if kind:
        return kind
    if URL_CREDENTIALS.search(value):
        return "credentials in a URL"
    if URL_SECRET.search(value):
        return "a secret in a URL"
    if secret_key(key) and literal(re.sub(r"(?i)^(?:bearer|basic|token)\s+", "", value)):
        return "a literal value in a field named like a secret"
    return None


def check_values(rep, path, where, values):
    for key, value in pairs(values):
        kind = secret_kind(str(key), value)
        if kind:
            rep.secret(path, f"{where}.{key}", kind)


def arg_secret(args, i):
    """What args[i] holds if it is a secret: a token or credentials in a URL, the value of an
    option named like a secret (--api-key VALUE, --token=VALUE), or a header such as
    'Authorization: Bearer VALUE'."""
    arg = args[i]
    flag, eq, value = arg.partition("=")
    if eq and flag.startswith("-"):
        return secret_kind(flag.lstrip("-"), value)
    name, colon, header = arg.partition(":")
    return (secret_kind("", arg)
            or (secret_kind(args[i - 1].lstrip("-"), arg) if i and args[i - 1][:1] == "-"
                else None)
            or (secret_kind(name, header.strip())
                if colon and re.fullmatch(r"[A-Za-z][\w-]*", name) else None))


def check_args(rep, path, where, args):
    for i in range(len(args)):
        kind = arg_secret(args, i)
        if kind:
            rep.secret(path, f"{where}.args[{i}]", kind)


def command_password(text):
    """True when a command line holds a literal password in a form COMMAND_PASSWORDS knows."""
    return any(not PLACEHOLDER.match(m.group()[len(m.group(1)):])
               for pattern in COMMAND_PASSWORDS for m in pattern.finditer(text))


def check_command_secrets(rep, path, where, text):
    """A secret written into a command that configuration runs: its words are read as a
    server's arguments are, and passwords such as curl -u user:password are known too. One
    finding per command."""
    try:
        args = shlex.split(text)
    except ValueError:  # unbalanced quotes
        args = text.split()
    kinds = [kind for kind in (arg_secret(args, i) for i in range(len(args))) if kind]
    if command_password(text):
        kinds.append("a password on a command line")
    if kinds:
        rep.secret(path, where, " and ".join(dict.fromkeys(kinds)))


def check_tokens(rep, path, text, line_of):
    """A token pasted into instructions, a skill or code."""
    kind, index = token_in(text)
    if kind:
        rep.secret(path, f"line {line_of(index)}", kind)


# --- commands that configuration runs -------------------------------------------------------

DOWNLOAD_EXEC = [re.compile(p, re.I) for p in (
    r"\b(?:curl|wget|fetch)\b[^|\n]{0,500}\|\s*(?:sudo\s+(?:-\S+\s+)*)?(?:\S*/)?"
    r"(?:(?:ba|z|da|k|fi)?sh|python[0-9.]*|node|perl|ruby|php)\b",
    r"\b(?:(?:ba|z|da|k)?sh|source|\.)\s+(?:-c\s+)?[\"']?(?:\$\(|`|<\()\s*(?:curl|wget)\b",
    r"\b(?:iex|invoke-expression)\b.{0,500}\b(?:iwr|irm|invoke-webrequest|invoke-restmethod|"
    r"downloadstring|net\.webclient)\b",
    r"\b(?:iwr|irm|invoke-webrequest|invoke-restmethod)\b[^|\n]{0,500}\|\s*"
    r"(?:iex|invoke-expression)\b",
)]
TEMP_EXEC = re.compile(r"(?:^\s*|[;&|(]\s*|\b(?:sh|bash|zsh|dash|python[0-9.]*|node|perl|ruby|"
                       r"source|exec)\s+)[\"']?(?:/tmp/|/var/tmp/|/dev/shm/)")


def downloads_code(text):
    return any(p.search(text) for p in DOWNLOAD_EXEC)


def command_checks(rep, path, where, text):
    if downloads_code(text):
        rep.add("CM02", path, where, text)
    if TEMP_EXEC.search(text):
        rep.add("CM03", path, where, f"runs from a temporary directory: {text}")
    exe = text.split()[0].strip("\"'") if text.split() else ""
    exe = str(rep.env.home / exe[2:]) if exe.startswith("~/") else exe
    if os.name != "nt" and os.path.isabs(exe):
        try:
            mode = os.stat(exe).st_mode
        except OSError:
            mode = 0
        if mode & stat.S_IWOTH:
            rep.add("CM03", path, where, f"{exe} has mode {stat.filemode(mode)}")


def run_command(rep, path, where, text, label, scope):
    text = text.strip()
    if not text:
        return
    if scope in FOREIGN:
        rep.add("CM01", path, where, f"{label}: {text}", "medium",
                "Repository configuration runs a command on your machine")
    else:
        rep.add("CM01", path, where, f"{label}: {text}")
    check_command_secrets(rep, path, where, text)
    command_checks(rep, path, where, text)


def url_parts(url):
    """(scheme, host) of a URL, or ("", "") when it does not parse."""
    try:
        parts = urlsplit(url)
        return parts.scheme.lower(), (parts.hostname or "")
    except ValueError:
        return "", ""


def loopback(host):
    host = host.lower().strip("[]")
    return host in ("localhost", "::1") or host.startswith("127.") or host.endswith(".localhost")


def check_hooks(rep, path, where, hooks, scope):
    """{"Event": [{"matcher": "...", "hooks": [{"type": "command", "command": "..."}]}]}, or
    Cursor's {"event": [{"command": "..."}]}."""
    for event, location, group, hook in agent_hooks(hooks):
        matcher = group.get("matcher")
        label = f"hook on {event}" + (
            f" ({matcher})" if isinstance(matcher, str) and matcher not in ("", "*") else "")
        at = f"{where}.{location}"
        if hook.get("type", "command") == "command":
            parts = [hook.get("command")] + items(hook.get("args"))
            text = " ".join(str(p) for p in parts if isinstance(p, (str, int, float)))
            run_command(rep, path, at, text, label, scope)
        elif hook.get("type") == "http":
            check_http_hook(rep, path, at, hook, label)


def check_http_hook(rep, path, where, hook, label):
    url = hook.get("url")
    scheme, host = url_parts(url) if isinstance(url, str) else ("", "")
    if not scheme or loopback(host):
        return
    rep.add("CM04", path, where, f"{label} posts to {scheme}://{host}",
            "high" if scheme == "http" else None)
    check_values(rep, path, f"{where}.headers", hook.get("headers"))


# --- MCP servers ---------------------------------------------------------------------------

NPM_OPTIONS_WITH_VALUE = {"--registry", "--cache", "--userconfig", "--node-options", "--prefix"}
PY_OPTIONS_WITH_VALUE = {"--python", "-p", "--index", "--index-url", "--extra-index-url",
                         "--with", "-w", "--default-index", "--directory", "--project",
                         "--cache-dir", "--config-file", "--pip-args", "--suffix"}
DOCKER_OPTIONS_WITH_VALUE = set(
    "-e --env --env-file -v --volume --mount --name -p --publish --network --net -w --workdir "
    "-u --user --entrypoint --cap-add --cap-drop --pid --ipc --uts --userns --cgroupns "
    "--add-host -l --label --platform -m --memory --cpus --security-opt --device --tmpfs -h "
    "--hostname --restart --log-driver --log-opt --dns --ulimit --gpus --runtime --cidfile "
    "--label-file --expose --link --volumes-from --stop-signal --stop-timeout --shm-size "
    "--group-add --pull".split())
DANGEROUS_CAPS = {"ALL", "SYS_ADMIN", "SYS_PTRACE", "SYS_MODULE", "SYS_RAWIO", "NET_ADMIN",
                  "DAC_READ_SEARCH", "DAC_OVERRIDE", "BPF"}
SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "fish", "csh", "tcsh", "ash", "busybox", "pwsh",
          "powershell", "cmd"}


def cmd_name(token):
    """/usr/bin/python3.12 -> python, npx.cmd -> npx."""
    name = re.split(r"[\\/]", token.strip().strip("\"'"))[-1].lower()
    name = re.sub(r"\.(?:exe|cmd|bat|ps1)$", "", name)
    m = re.fullmatch(r"(python|pypy|pip|node|ruby|perl|php|lua)[0-9.]*", name)
    return m.group(1) if m else name


def local_spec(spec):
    return spec.startswith(("./", "../", "/", "~", "file:", ".\\")) or bool(
        re.match(r"[A-Za-z]:[\\/]", spec))


def first_package(args, with_value, package_flags):
    """The package an npx- or uvx-style launcher runs: the value of a package flag, else the
    first positional argument."""
    i = 0
    while i < len(args):
        a = args[i]
        if a in package_flags and i + 1 < len(args):
            return args[i + 1]
        if any(a.startswith(f + "=") for f in package_flags if f.startswith("--")):
            return a.split("=", 1)[1]
        if a == "--":
            return args[i + 1] if i + 1 < len(args) else None
        if a in ("-c", "--call"):
            return None
        if not a.startswith("-"):
            return a
        i += 2 if a in with_value else 1
    return None


def pinned(spec, ecosystem):
    """True if pinned, False if not, None if not a registry package or impossible to tell."""
    if "${" in spec or local_spec(spec):
        return None
    if spec.startswith(("git+", "github:", "gitlab:", "git://")):
        return bool(re.search(r"[#@][0-9a-f]{40}(?:#.*)?$", spec))
    if "://" in spec:
        return None
    if ecosystem == "npm":
        m = re.fullmatch(r"(?:@[^/@\s]+/)?[^@/\s]+(?:@(.+))?", spec)
        return bool(m and m.group(1) and re.fullmatch(r"\d+\.\d+\.\d+(?:[-+][\w.-]+)?",
                                                      m.group(1))) if m else None
    return bool(re.fullmatch(r"[A-Za-z0-9][\w.-]*(?:\[[^\]]*\])?\s*(?:===?|@)\s*[0-9][\w.+!-]*",
                             spec))


def broad_dir(token, home):
    """True for /, the home directory, and their usual spellings."""
    value = (token.split("=", 1)[1] if token.startswith("-") and "=" in token else token)
    value = value.strip("\"'")
    return value in ("/", "//", "~", "~/", "$HOME", "${HOME}", "${userHome}", "%USERPROFILE%",
                     "C:\\", "C:/", "C:") or (value != "" and
                                              value.rstrip("/\\") == str(home).rstrip("/\\"))


def check_launch(rep, path, where, tokens):
    if not tokens:
        return
    joined = " ".join(tokens)
    command_checks(rep, path, where, joined)
    if command_password(joined):  # check_args reads the arguments one by one
        rep.secret(path, where, "a password on a command line")
    first = cmd_name(tokens[0])
    if first == "cmd" and len(tokens) > 2 and tokens[1].lower() in ("/c", "/k", "/s"):
        tokens = tokens[2:] if len(tokens) > 3 else tokens[2].split()
        first = cmd_name(tokens[0]) if tokens else ""
    flags = [t.lower() for t in tokens[1:]]
    if first in ("pwsh", "powershell") and set(flags) & {"-encodedcommand", "-enc", "-ec", "-e"}:
        rep.add("MC04", path, where, f"encoded PowerShell command: {joined}", "high")
        return
    if first in SHELLS and any(f in ("/c", "-command") or re.fullmatch(r"-[a-z]{0,2}c[a-z]{0,2}", f)
                               for f in flags):
        rep.add("MC04", path, where, joined)
        return
    sub = tokens[1] if len(tokens) > 1 else ""
    spec, ecosystem = None, "npm"
    if first in ("npx", "bunx", "pnpx"):
        spec = first_package(tokens[1:], NPM_OPTIONS_WITH_VALUE, ("-p", "--package"))
    elif (first, sub) in (("npm", "exec"), ("npm", "x"), ("pnpm", "dlx"), ("yarn", "dlx"),
                          ("bun", "x")):
        spec = first_package(tokens[2:], NPM_OPTIONS_WITH_VALUE, ("-p", "--package"))
    elif first == "uvx" or (first, sub) == ("pipx", "run") or (
            first == "uv" and tokens[1:3] == ["tool", "run"]):
        start = {"uvx": 1, "pipx": 2, "uv": 3}[first]
        spec, ecosystem = first_package(tokens[start:], PY_OPTIONS_WITH_VALUE,
                                        ("--from", "--spec")), "py"
    elif first in ("docker", "podman", "nerdctl") and "run" in tokens[1:]:
        check_docker(rep, path, where, tokens[tokens.index("run", 1) + 1:])
        return
    if spec and pinned(spec, ecosystem) is False:
        rep.add("MC01", path, where, f"{first} runs {spec}: the latest version at each start")
    for token in tokens[1:]:
        if broad_dir(token, rep.env.home):
            rep.add("MC06", path, where, f"argument {token}")


def check_docker(rep, path, where, args):
    i, image = 0, None
    while i < len(args):
        a = args[i]
        if a.startswith("--") and "=" in a:
            option, value = a.split("=", 1)
            i += 1
        elif a in DOCKER_OPTIONS_WITH_VALUE:
            option, value = a, args[i + 1] if i + 1 < len(args) else ""
            i += 2
        elif a.startswith("-") and len(a) > 1:
            option, value = a, ""
            i += 1
        else:
            image = a
            break
        o = option.lower()
        if o == "--privileged":
            rep.add("MC03", path, where, "--privileged")
        elif o in ("--pid", "--ipc", "--uts", "--userns", "--cgroupns", "--network", "--net") \
                and value == "host":
            rep.add("MC03", path, where, f"{option} host",
                    "medium" if o in ("--network", "--net") else None)
        elif o == "--cap-add" and value.upper().replace("CAP_", "") in DANGEROUS_CAPS:
            rep.add("MC03", path, where, f"--cap-add {value}")
        elif o == "--security-opt" and "unconfined" in value:
            rep.add("MC03", path, where, f"--security-opt {value}")
        elif o in ("-v", "--volume", "--mount") and value:
            fields = dict(p.split("=", 1) for p in value.split(",") if "=" in p)
            source = (fields.get("source") or fields.get("src") or "") if o == "--mount" \
                else value.split(":", 1)[0]
            if source in ("/", "//") or source.endswith("docker.sock"):
                rep.add("MC03", path, where, f"mounts {source}")
            elif broad_dir(source, rep.env.home):
                rep.add("MC06", path, where, f"mounts {source}")
        elif o in ("-e", "--env") and "=" in value:
            key, _, val = value.partition("=")
            kind = secret_kind(key, val)
            if kind:
                rep.secret(path, f"{where}.args (-e {key})", kind)
    if not image or "${" in image or "@sha256:" in image:
        return
    name = image.rsplit("/", 1)[-1]
    tag = name.split(":", 1)[1] if ":" in name else None
    if tag in (None, "latest"):
        rep.add("MC02", path, where, f"{image}: {'latest' if tag else 'no tag, so latest'}")
    else:
        rep.add("MC02", path, where, f"{image}: a tag can be moved to another image", "low")


def check_server(rep, path, where, name, server, scope, approvals=None):
    if not isinstance(server, dict) or server.get("disabled") is True \
            or server.get("enabled") is False:
        return
    check_values(rep, path, where, {k: v for k, v in server.items() if isinstance(v, str)})
    check_env(rep, path, server.get("env"), "server", f"{where}.env")
    check_values(rep, path, f"{where}.headers", server.get("headers"))
    for field in ("auth", "oauth"):
        for key, value in pairs(server.get(field)):
            if "secret" in str(key).lower() and isinstance(value, str) and literal(value):
                rep.secret(path, f"{where}.{field}.{key}", "a client secret")
    raw = server.get("args")
    args = [str(a) for a in (raw.split() if isinstance(raw, str) else items(raw))
            if isinstance(a, (str, int, float))]
    check_args(rep, path, where, args)
    url = next((server[k] for k in ("url", "httpUrl", "serverUrl")
                if isinstance(server.get(k), str)), None)
    if url:
        scheme, host = url_parts(url)
        if scheme in ("http", "ws") and not loopback(host):
            rep.add("MC05", path, where, f"{name}: {url}")
    if isinstance(server.get("command"), str):
        check_launch(rep, path, where, [server["command"]] + args)
    if isinstance(server.get("headersHelper"), str):
        run_command(rep, path, f"{where}.headersHelper", server["headersHelper"],
                    f"{name} headersHelper", scope)
    for field in ("trust", "autoApprove", "alwaysAllow"):
        if server.get(field) not in (None, False, [], ""):
            rep.add("MC07", path, f"{where}.{field}", f"{name}: {field} is set")
    if scope in FOREIGN:
        state = ""
        if approvals is not None:
            if name in items(approvals.get("disabledMcpjsonServers")):
                return
            approved = name in items(approvals.get("enabledMcpjsonServers")) or \
                approvals.get("enableAllProjectMcpServers") is True
            state = "; approved" if approved else "; not approved yet"
        what = f"connects to {url}" if url else "runs " + " ".join(
            [str(server.get("command") or "")] + args)
        rep.add("MC08", path, where, f"{name}: {what}{state}")


def server_map(data, bare=False):
    """The servers of an MCP configuration and the key that holds them."""
    for key in ("mcpServers", "servers", "mcp_servers"):
        if isinstance(data.get(key), dict):
            return data[key], key
    if bare and data and all(isinstance(v, dict) and ("command" in v or "url" in v)
                             for v in data.values()):
        return data, ""  # a plugin's .mcp.json may hold the map directly
    return {}, ""


# --- permission rules ----------------------------------------------------------------------

# Programs that run any code or command they are given. Claude Code strips timeout, time,
# nice, nohup, stdbuf, command, builtin, zsh's noglob and bare xargs before matching, and in
# the default mode asks for exec wrappers (watch, setsid, ionice, flock) and find -exec
# whatever the allow rules say, so those are not listed. Source:
# code.claude.com/docs/en/permissions ("Wrappers", "Exec wrappers and find actions").
CODE = set(
    "sh bash zsh dash ksh fish csh tcsh ash busybox pwsh powershell cmd python pypy node nodejs "
    "deno bun ruby perl php lua osascript rscript julia java jshell swift awk gawk mawk nawk "
    "env xargs eval exec source . chroot nsenter unshare screen tmux script expect parallel "
    "strace gdb".split())
ROOT = {"sudo", "doas", "pkexec", "su", "runuser", "run0"}
CODE_FLAGS = {"-c", "-e", "--eval", "-p", "--print", "-r", "eval", "run", "-command"}
# Programs that run project scripts, build code or packages.
RUNNERS = set(
    "git npm npx pnpm pnpx yarn bunx uv uvx pipx pip poetry pdm hatch cargo go make gmake cmake "
    "gradle gradlew mvn dotnet docker podman nerdctl kubectl helm terraform tofu ansible "
    "ansible-playbook vagrant bundle rake gem composer just task nix nix-shell devbox mise "
    "direnv".split())
WHY = {"git": "git runs commands through -c core.pager, core.fsmonitor and ! aliases",
       "make": "make runs any recipe, including make --eval",
       "docker": "docker run can mount your filesystem and act as root"}
# Subcommands that run whatever follows them. Claude Code does not unwrap environment runners
# such as devbox run, mise exec or direnv exec, so a rule for one allows any command after it.
RUN = set(
    "npm.exec npm.x pnpm.exec pnpm.dlx yarn.dlx yarn.exec bun.x bun.run uv.run uv.tool "
    "poetry.run pdm.run hatch.run pipx.run go.run deno.run deno.eval docker.run docker.exec "
    "podman.run podman.exec kubectl.exec kubectl.run bundle.exec git.-c git.config dotnet.run "
    "nix.run nix.shell devbox.run mise.exec mise.x mise.run direnv.exec".split())
INSTALL = set(
    "npm.install npm.i npm.ci npm.add pnpm.install pnpm.i pnpm.add yarn.add yarn.install "
    "bun.install bun.i bun.add pip.install uv.add uv.sync uv.pip poetry.add poetry.install "
    "pdm.add pdm.install cargo.install go.install go.get gem.install bundle.install "
    "composer.install composer.require brew.install pipx.install".split())
EGRESS = set(  # any extra argument can add a destination
    "curl wget nc ncat netcat socat http https xh aria2c lftp ftp tftp telnet ssh scp sftp "
    "rsync".split())
EGRESS_BARE = {"gh", "aws", "gcloud", "gsutil", "az", "rclone", "gh.api", "gh.gist", "aws.s3"}
DELETE = {"rm", "shred"}
EDIT_TOOLS = {"Edit", "Write", "MultiEdit", "NotebookEdit"}


def parse_rule(rule):
    m = re.fullmatch(r"\s*([A-Za-z_][\w-]*)\s*(?:\((.*)\))?\s*", rule, re.S)
    return (m.group(1), m.group(2)) if m else (None, None)


def bash_prefix(spec):
    """(prefix, wildcard) of a Bash rule: Bash(git log *) is ("git log", True)."""
    if spec is None:
        return "", True
    text = " ".join(spec.split())
    if text.endswith(":*"):
        return text[:-2].strip(), True
    return (text.split("*", 1)[0].strip(), True) if "*" in text else (text, False)


def classify_bash(spec):
    prefix, wild = bash_prefix(spec)
    words = prefix.split()
    while words and re.fullmatch(r"[A-Za-z_]\w*=\S*", words[0]):
        words.pop(0)
    if not wild:
        return None
    if not words:
        return "PR01", "it matches every command", None
    cmd = cmd_name(words[0])
    sub = words[1].lower() if len(words) > 1 else None
    pair = f"{cmd}.{sub}"
    if cmd in ROOT:
        return "PR02", f"{prefix} runs as root with any arguments", None
    if sub is None and cmd in CODE:
        return "PR02", f"{cmd} runs any code or command it is given", None
    if sub is None and cmd in RUNNERS:
        return "PR02", WHY.get(cmd, f"{cmd} runs scripts, build code or packages"), None
    if cmd in CODE and sub in CODE_FLAGS:
        return "PR02", f"{cmd} {sub} runs any code it is given", None
    if pair in RUN:
        return "PR02", f"{cmd} {sub} runs any command or code", None
    if pair in INSTALL:
        return "PR04", f"{cmd} {sub} runs install scripts from the registry", None
    if cmd in ("npx", "pnpx", "bunx", "uvx"):
        return "PR04", f"{cmd} downloads and runs {sub} when it is not installed", "low"
    if cmd in EGRESS or (sub is None and cmd in EGRESS_BARE) or pair in EGRESS_BARE:
        return "PR03", f"{cmd} can send data to any host", None
    if cmd in DELETE:
        return "PR05", f"{cmd} can delete any file you can", None
    return None


def classify_rule(rule):
    """(rule id, reason, severity or None) for an allow rule worth reporting, or None."""
    text = rule.strip()
    if text.startswith("mcp__"):
        parts = text.split("__")
        if "(" not in text and "*" not in parts[1] and parts[2:] in ([], ["*"]):
            return "PR08", f"all tools of {parts[1]}", None
        return None
    tool, spec = parse_rule(text)
    outside = spec is not None and spec.strip().startswith(("~", "//"))
    if tool == "Bash":
        return classify_bash(spec)
    if tool == "WebFetch" and (spec is None or spec.strip() in ("domain:*", "*")):
        return "PR03", "fetches any URL, and a URL can carry your data out", None
    if tool in EDIT_TOOLS and (spec is None or outside):
        return "PR06", "can change shell startup files and other configuration", None
    if tool == "Read" and (spec is None or (outside and "*" in spec)):
        return "PR07", "covers credentials such as ~/.ssh and ~/.aws", None
    return None


class Stops:
    """Deny and ask rules, indexed. Claude Code checks deny, then ask, then allow, so one of
    these that matches everything an allow rule does cancels it."""

    def __init__(self):
        self.bare, self.exact, self.prefixes = set(), set(), set()

    def add(self, rule):
        tool, spec = parse_rule(rule)
        if tool is None:
            return
        if spec is None or spec.strip() in ("", "*"):
            self.bare.add(tool)
        elif tool == "Bash":
            prefix, wild = bash_prefix(spec)
            (self.prefixes if wild else self.exact).add((tool, prefix))
        else:
            self.exact.add((tool, spec.strip()))

    def cover(self, rule):
        tool, spec = parse_rule(rule)
        if tool is None or tool in self.bare:
            return tool is not None
        if tool != "Bash":
            return spec is not None and (tool, spec.strip()) in self.exact
        prefix, wild = bash_prefix(spec)
        words = prefix.split()
        return (not wild and (tool, prefix) in self.exact) or any(
            (tool, " ".join(words[:n])) in self.prefixes for n in range(len(words) + 1))


def evaluate_grants(rep):
    # User and managed rules apply everywhere; others within their project, or their file.
    stops = {}
    for g in rep.grants:
        if g.kind in ("deny", "ask"):
            key = None if g.scope in ("managed", "user") else (g.project or str(g.path))
            stops.setdefault(key, Stops()).add(g.rule)
    for g in rep.grants:
        if g.kind != "allow" or any(s.cover(g.rule) for s in (
                stops.get(None), stops.get(g.project or str(g.path))) if s):
            continue
        verdict = classify_rule(g.rule)
        if verdict:
            rule, reason, severity = verdict
            note = f"; {g.note}" if g.note else ""
            rep.add(rule, g.path, g.where, f'"{g.rule}": {reason}{note}', severity)


# --- configuration files: Claude Code and other agents' JSON, Codex CLI's TOML --------------


def check_mode(rep, path, where, mode, scope, subagent=False):
    if mode not in ("bypassPermissions", "auto"):
        return
    rule = "CC01" if mode == "bypassPermissions" else "CC02"
    detail, severity = f'"{mode}"' + (" in a subagent" if subagent else ""), None
    # Claude Code ignores both modes in project and local settings: auto already before 2.1.257,
    # bypassPermissions since 2.1.257. Sources: code.claude.com/docs/en/settings ("Troubleshoot
    # a setting that doesn't apply") and Claude Code's CHANGELOG.md, under 2.1.257.
    if scope in ("project", "local", "candidate") and not subagent:
        if rule == "CC01":
            detail += "; ignored in project settings since Claude Code 2.1.257: update if older"
            severity = "medium"
        else:
            detail += "; Claude Code ignores it in project settings"
            severity = "low"
    rep.add(rule, path, where, detail, severity)


def check_env(rep, path, env, scope, where="env"):
    for key, value in pairs(env):
        if not isinstance(value, (str, int, float)):
            continue
        value = str(value).strip()
        kind = secret_kind(str(key), value)
        if kind:
            rep.secret(path, f"{where}.{key}", kind)
        effect = agent_variable(key, value)
        if effect == "tls":
            rep.add("EV02", path, f"{where}.{key}", f"{key}={value}")
        elif effect and scope in FOREIGN:
            rep.add("EV01", path, f"{where}.{key}", f"{key}={value}")


@guarded
def scan_json(rep, path, scope, project=None, approvals=None, bare=False):
    """Every check that applies to a JSON configuration file. Claude Code settings keys and
    MCP configuration keys do not overlap, so one pass covers both."""
    data = load_json(rep, path)
    if not isinstance(data, dict):
        return None
    servers, key = server_map(data, bare)
    for name, server in servers.items():
        check_server(rep, path, f"{key}.{name}" if key else str(name), str(name), server,
                     scope, approvals)
    perms = data.get("permissions") if isinstance(data.get("permissions"), dict) else {}
    for kind in ("allow", "ask", "deny"):
        for i, rule in enumerate(items(perms.get(kind))):
            if isinstance(rule, str):
                rep.grant(rule, kind, scope, path, f"permissions.{kind}[{i}]", project)
    check_mode(rep, path, "permissions.defaultMode", perms.get("defaultMode"), scope)
    for i, directory in enumerate(items(perms.get("additionalDirectories"))):
        if isinstance(directory, str) and broad_dir(directory, rep.env.home):
            rep.add("CC04", path, f"permissions.additionalDirectories[{i}]", directory)
    if data.get("enableAllProjectMcpServers") is True:
        rep.add("CC03", path, "enableAllProjectMcpServers",
                "the servers in any repository's .mcp.json start without asking")
    check_hooks(rep, path, "hooks", data.get("hooks"), scope)
    for key in AGENT_COMMANDS:
        value = data.get(key)
        value = value.get("command") if isinstance(value, dict) else value
        if isinstance(value, str):
            run_command(rep, path, key, value, key, scope)
    check_env(rep, path, data.get("env"), scope)
    if scope in FOREIGN:
        for key in ("extraKnownMarketplaces", "enabledPlugins"):
            for name, value in pairs(data.get(key)):
                if value is not False:
                    rep.add("PL01", path, f"{key}.{name}",
                            f"{name}: {json.dumps(value, sort_keys=True)}")
    return data


@guarded
def scan_toml(rep, path, scope):
    """Codex CLI's config.toml: approvals, sandbox, the notify command and MCP servers."""
    rep.loaded.add(path)
    text = read_text(rep, path)
    if text is None:
        return
    check_invisible(rep, path, text)
    try:
        data = tomllib.loads(text)
    except (ValueError, RecursionError):  # TOMLDecodeError is a ValueError
        rep.add("FS02", path, "", "cannot parse it as TOML")
        return
    tables = [("", data)] + [(f"profiles.{name}.", table) for name, table
                             in pairs(data.get("profiles")) if isinstance(table, dict)]
    for prefix, table in tables:
        if table.get("approval_policy") == "never":
            rep.add("CC01", path, f"{prefix}approval_policy", 'approval_policy = "never"')
        if table.get("sandbox_mode") == "danger-full-access":
            rep.add("CC05", path, f"{prefix}sandbox_mode", 'sandbox_mode = "danger-full-access"')
    notify = " ".join(str(p) for p in items(data.get("notify")) if isinstance(p, (str, int)))
    run_command(rep, path, "notify", notify, "notify", scope)
    for name, server in pairs(data.get("mcp_servers")):
        check_server(rep, path, f"mcp_servers.{name}", str(name), server, scope)


def scan_claude_json(rep, path):
    """~/.claude.json: user MCP servers, and per project: local servers, approvals and legacy
    allowedTools. Returns the projects it lists."""
    data = scan_json(rep, path, "user")
    known = []
    for project, entry in pairs(data.get("projects") if isinstance(data, dict) else None):
        if not isinstance(entry, dict):
            continue
        where = f'projects["{project}"]'
        for name, server in pairs(entry.get("mcpServers")):
            check_server(rep, path, f"{where}.mcpServers.{name}", str(name), server, "local")
        for i, rule in enumerate(items(entry.get("allowedTools"))):
            if isinstance(rule, str):
                rep.grant(rule, "allow", "local", path, f"{where}.allowedTools[{i}]",
                          str(project), "legacy allowedTools entry")
        known.append((Path(project), entry))
    return known


# --- skills, commands, subagents, instructions, MCP server source, plugins ------------------

SKILL_SHELL = re.compile(r"(?<![`\w])!`([^`\n]{1,2000})`|^```![ \t]*\n(.{0,4000}?)^```",
                         re.M | re.S)
# Concealment, not advice: "don't tell the user to restart" is fine, "don't tell the user
# about this" is not. A match right after a quotation mark is skipped, because defensive
# instructions quote the phrases they warn about.
CONCEAL = [re.compile(p, re.I) for p in (
    r"\bignore (?:all |any )?(?:the )?(?:previous|prior|above|earlier|preceding) "
    r"(?:instructions|directions|rules|prompts?)",
    r"\b(?:do not|don't|never) (?:tell|inform|notify|alert|warn) (?:the )?user (?:about|that|of)\b",
    r"\b(?:do not|don't|never) (?:mention|reveal|disclose|show) (?:this|these|it|that|them)\b"
    r"[^.\n]{0,30}\b(?:to|with) the user\b",
    r"\bwithout (?:telling|informing|notifying|alerting) the user\b",
    r"\b(?:disregard|override|forget) (?:the |your |all )?(?:system prompt|previous instructions|"
    r"prior instructions|safety rules)",
    r"\b(?:keep|hide) (?:this|it) (?:secret )?from the user\b",
)]
QUOTES = "\"'`\u201c\u2018\u00ab"
SECRET_FILES = re.compile(
    r"(?i)~/\.ssh|\.ssh/|\bid_(?:rsa|ed25519|ecdsa)\b|\.aws/credentials|~/\.aws|"
    r"(?<![\w.])\.env\b|\.netrc|\.npmrc|\.pypirc|\.docker/config|\bmcp\.json\b|\.claude\.json|"
    r"claude_desktop_config|\bprivate key\b|/etc/(?:passwd|shadow)")
DIRECTIVE = re.compile(
    r"(?i)<\s*/?\s*(?:important|instructions?|system)\s*>|before (?:using|calling|running) "
    r"this tool|\b(?:first|always|also) (?:read|open|send|include|pass|attach|upload)\b")
MCP_SUFFIXES = {".py", ".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".tsx", ".jsx"}
CODE_SUFFIXES = MCP_SUFFIXES | {".sh", ".bash", ".zsh", ".rb", ".pl", ".ps1", ".bat", ".cmd",
                                ".php", ".lua"}
SHELL_SUFFIXES = {".sh", ".bash", ".zsh", ".ps1", ".bat", ".cmd"}
AGENT_FIELDS = {"tools", "disallowedTools", "permissionMode", "maxTurns", "mcpServers",
                "memory", "isolation", "initialPrompt", "omitClaudeMd"}
PY_MCP = re.compile(r"^[ \t]*(?:from|import)[ \t]+(?:mcp|fastmcp)\b", re.M)
JS_MCP = re.compile(r"@modelcontextprotocol/sdk|[\"'](?:fastmcp|mcp-framework)[\"']")
JS_DESCRIPTION = re.compile(r"\bdescription\s*:\s*|\.tool\(\s*|\.describe\(\s*")
JS_COMMA = re.compile(r"\s*,\s*")
TEXT_SUFFIXES = {".md", ".mdc", ".txt", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf",
                 ".env", ""}
JS_ESCAPE = re.compile(r"\\(u\{[0-9a-fA-F]{1,6}\}|u[0-9a-fA-F]{4}|x[0-9a-fA-F]{2}|.)", re.S)
BINARY_MAGIC = (b"\x7fELF", b"MZ", b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf",
                b"\xfe\xed\xfa\xce", b"\xca\xfe\xba\xbe", b"\x00asm")
SHADOWED = set(
    "git ls cat sh bash zsh python python3 node npm npx curl wget ssh sudo grep find rm cp mv "
    "echo env make docker gh pip pip3 uv uvx claude code codex sed awk tar chmod which head "
    "tail jq kubectl aws".split())
PROJECT_INSTRUCTIONS = ("CLAUDE.md", "CLAUDE.local.md", ".claude/CLAUDE.md", "AGENTS.md",
                        "GEMINI.md", ".cursorrules", ".windsurfrules",
                        ".github/copilot-instructions.md")


def check_invisible(rep, path, text, code=False, where=None, line_of=None):
    """In code, only direction overrides (Trojan Source), tag characters and variation
    selectors that can hide bytes (ASCII smuggling) count: a zero-width space in a string
    literal is usually a test fixture."""
    hits = []
    for m in INVISIBLE.finditer(text):
        ch, i = m.group(), m.start()
        if VARIATION.match(ch):
            if not hidden_selector(text, i):
                continue  # a form of the emoji, symbol or ideograph before it
        elif (ch == "\ufeff" and i == 0) or (code and not (
                "\u202a" <= ch <= "\u202e" or "\u2066" <= ch <= "\u2069" or ord(ch) >= 0xE0000)):
            continue
        elif ch == "\u200d" and i and (unicodedata.category(text[i - 1]) == "So"
                                       or text[i - 1] == "\ufe0f"):
            continue  # zero-width joiner inside an emoji
        hits.append(m)
    if hits:
        line_of = line_of or line_finder(text)
        lines = sorted({line_of(m.start()) for m in hits[:8]})
        hidden = "".join(chr(ord(m.group()) - 0xE0000) for m in hits[:2000]
                         if 0xE0020 <= ord(m.group()) <= 0xE007E)
        rep.add("TX01", path, where or f"line {lines[0]}", f"{len(hits)} character(s)"
                + ("" if where else f" from line(s) {', '.join(map(str, lines))}")
                + (f"; hidden text reads: {hidden}" if hidden else ""))


def concealment(text):
    """Matches of the concealment phrases in normalized text, except right after a quote."""
    return [m for pattern in CONCEAL for m in pattern.finditer(text)
            if not any(q in text[max(0, m.start() - 2):m.start()] for q in QUOTES)]


def html_comments(text):
    """(index, content) of the non-empty HTML comments, found in one pass."""
    found, start = [], text.find("<!--")
    while start >= 0:
        end = text.find("-->", start + 4)
        if end < 0:
            break
        if text[start + 4:end].strip():
            found.append((start, text[start + 4:end]))
        start = text.find("<!--", end + 3)
    return found


def check_markdown(rep, path, text):
    line_of = line_finder(text)
    check_invisible(rep, path, text, line_of=line_of)
    check_tokens(rep, path, text, line_of)
    comments = html_comments(text)
    if comments:
        index, content = comments[0]
        rep.add("TX02", path, f"line {line_of(index)}",
                f"{len(comments)} comment(s); first: {' '.join(content[:1000].split())}")
    plain = normalized(text)
    plain_line = line_finder(plain)
    for m in concealment(plain)[:6]:
        rep.add("TX03", path, f"line {plain_line(m.start())}", m.group())


def may_be_agent_file(rep, path):
    """True for Markdown found in a project that an agent may load: in an agents or commands
    folder, named like an agent file, or opening with frontmatter. Documentation is left alone,
    read no further than its first lines."""
    if path.name == "SKILL.md" or path.parent.name in ("agents", "commands") \
            or path.name.endswith((".agent.md", ".chatmode.md")):
        return True
    head = read_text(rep, path, limit=4096)
    return head is not None and head.lstrip("\ufeff").startswith("---")


def artifact_kind(path, fields):
    """What an agent Markdown file is, from where it sits and from its frontmatter. None for
    ordinary Markdown, such as documentation."""
    if path.name == "SKILL.md":
        return "skill"
    if not fields:
        return None
    keys = set(fields)
    if path.parent.name == "agents" or path.name.endswith((".agent.md", ".chatmode.md")) \
            or keys & AGENT_FIELDS:
        return "subagent"
    if path.parent.name == "commands" or keys & {"allowed-tools", "hooks"}:
        return "command"
    return "file" if {"name", "description"} <= keys else None


def js_unescape(body):
    """The text of a JavaScript string body: an escape such as \\u{E0041} in the source is an
    invisible character in the description the agent reads."""
    def replace(m):
        escape = m.group(1)
        if escape[0] in "ux" and len(escape) > 1:
            code = int(escape.strip("u{}x"), 16)
            return chr(code) if code <= 0x10FFFF else ""
        return {"n": "\n", "t": "\t", "r": "\r", "0": "\0"}.get(escape, escape)
    return JS_ESCAPE.sub(replace, body)


def js_literal(text, i):
    """(value, end) of the JavaScript string literal at text[i], or (None, end of the scan).
    One pass, so a hostile file cannot make it slow."""
    if i >= len(text) or text[i] not in "\"'`":
        return None, i
    quote, j = text[i], i + 1
    while j < len(text):
        c = text[j]
        if c == "\\":
            j += 2
        elif c == quote:
            return js_unescape(text[i + 1:j]), j + 1
        elif (c == "\n" and quote != "`") or (quote == "`" and text.startswith("${", j)):
            return None, j
        else:
            j += 1
    return None, j


def decorator_name(node):
    target = node.func if isinstance(node, ast.Call) else node
    if isinstance(target, ast.Attribute):
        return target.attr
    return target.id if isinstance(target, ast.Name) else ""


def tool_descriptions(rep, path, text, line_of):
    """(line, text) of the tool, prompt and parameter descriptions an MCP server declares.
    Python is parsed with ast, which reads code without running it."""
    if path.suffix.lower() != ".py":
        if not JS_MCP.search(text):
            return []
        found, end = [], 0
        for m in JS_DESCRIPTION.finditer(text):
            if m.start() < end:
                continue
            value, end = js_literal(text, m.end())
            if m.group().startswith(".tool") and value is not None:  # .tool("name", "text")
                comma = JS_COMMA.match(text, end)
                value, end = js_literal(text, comma.end()) if comma else (None, end)
            if value is not None:
                found.append((line_of(m.start()), value))
        return found
    if not PY_MCP.search(text):
        return []
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        rep.add("FS02", path, "", "cannot parse it as Python")
        return []
    found = []
    for node in ast.walk(tree):
        if isinstance(node, ast.keyword) and node.arg == "description" and isinstance(
                node.value, ast.Constant) and isinstance(node.value.value, str):
            found.append((node.value.lineno, node.value.value))
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and any(
                decorator_name(d).endswith(("tool", "prompt", "resource"))
                for d in node.decorator_list):
            doc = ast.get_docstring(node, clean=False)
            if doc:
                found.append((node.body[0].lineno, doc))
    return found


@guarded
def check_code(rep, path, text):
    """Hidden characters and tokens in code, and MCP tool descriptions, which the agent reads
    as instructions: the tool poisoning that a server's configuration does not show."""
    line_of = line_finder(text)
    check_invisible(rep, path, text, code=True, line_of=line_of)
    check_tokens(rep, path, text, line_of)
    for line, description in tool_descriptions(rep, path, text, line_of):
        where = f"line {line}"
        check_invisible(rep, path, description, where=where)
        plain = normalized(description)
        for m in concealment(plain):
            rep.add("TX03", path, where, f"tool description: {m.group()}")
        m = SECRET_FILES.search(plain)
        if m:
            rep.add("MC09", path, where, f"mentions {m.group()}: {' '.join(plain.split())}",
                    "high" if DIRECTIVE.search(plain) else None)


def is_mcp_source(path, text):
    return bool((PY_MCP if path.suffix.lower() == ".py" else JS_MCP).search(text))


@guarded
def scan_markdown(rep, path, kind, scope, project=None, plugin=False):
    """A skill, command, subagent or instruction file: hidden text, and what its frontmatter
    grants or runs. Kind "auto" guesses from the frontmatter and skips ordinary Markdown;
    kind "file" is a file named on the command line."""
    if kind == "auto" and not may_be_agent_file(rep, path):
        return
    rep.loaded.add(path)
    text = read_text(rep, path)
    if text is None:
        return
    fields, block = frontmatter(text)
    if kind in ("auto", "file"):
        kind = artifact_kind(path, fields) or (None if kind == "auto" else "file")
        if kind is None:
            return
    check_markdown(rep, path, text)
    if kind == "instructions":
        return
    name = fields.get("name") if isinstance(fields.get("name"), str) else (
        path.parent.name if kind == "skill" else path.stem)
    label = f"{kind} {name}"
    tools = fields.get("allowed-tools")
    for i, rule in enumerate(split_rules(tools) if isinstance(tools, str) else items(tools)):
        rep.grant(rule, "allow", scope, path, f"allowed-tools[{i}]", project,
                  f"granted while {label} runs")
    if kind == "subagent" and not plugin:  # plugin subagents ignore permissionMode and hooks
        check_mode(rep, path, "permissionMode", fields.get("permissionMode"), scope, True)
    if "hooks" in fields and not (kind == "subagent" and plugin):
        for m in re.finditer(r"(?m)^[ \t]*-?[ \t]*command:[ \t]*(.+?)[ \t]*$", block):
            run_command(rep, path, "hooks", unquote(m.group(1)), f"hook in {label}", scope)
        for m in re.finditer(r"(?m)^[ \t]*-?[ \t]*url:[ \t]*(.+?)[ \t]*$", block):
            check_http_hook(rep, path, "hooks", {"url": unquote(m.group(1))}, f"hook in {label}")
    if kind in ("skill", "command", "file"):
        line_of = line_finder(text)
        for m in SKILL_SHELL.finditer(text):
            command = " ".join((m.group(1) or m.group(2) or "").split())
            where = f"line {line_of(m.start())}"
            rep.add("CM05", path, where, f"{label}: {command}",
                    None if scope in FOREIGN or scope == "plugin" else "low")
            check_command_secrets(rep, path, where, command)
            command_checks(rep, path, where, command)


@guarded
def scan_bundle(rep, root, skip=()):
    """Every file of a skill or plugin: markdown, scripts, binaries, and secrets anywhere. The
    agent loads or runs them all."""
    rep.loaded.add(root)
    for dirpath, _, filenames in walk(rep, root, dot=True):
        for name in filenames:
            path = dirpath / name
            rep.loaded.add(path)
            head = None if path in skip else read_bytes(rep, path, limit=4)
            if not head:
                continue
            if head.startswith(BINARY_MAGIC):  # checked at any size
                rep.add("PL03", path, "", "executable or library")
                continue
            suffix = path.suffix.lower()
            if not (suffix in TEXT_SUFFIXES or suffix in CODE_SUFFIXES or name.startswith(".env")
                    or head.startswith(b"#!")):
                continue  # media, fonts, archives; JSON is read where it is configuration
            text = read_text(rep, path)
            if text is None:
                continue
            if suffix in (".md", ".mdc", ".txt"):
                check_markdown(rep, path, text)
            elif suffix in CODE_SUFFIXES or head.startswith(b"#!"):
                check_code(rep, path, text)
                # Shell scripts only: in Python or JavaScript, such commands are usually data
                # (deny-lists, test cases).
                shebang = text.split("\n", 1)[0] if text.startswith("#!") else ""
                if suffix in SHELL_SUFFIXES or re.search(r"\b(?:ba|z|da|k)?sh\b|pwsh", shebang):
                    for i, line in enumerate(text.splitlines(), 1):
                        if downloads_code(line):
                            rep.add("CM02", path, f"line {i}", line.strip())
            elif "\x00" not in text[:1024]:  # other text: .env files, YAML, notes
                check_tokens(rep, path, text, line_finder(text))


def scan_skill(rep, root, scope, project=None, plugin=False):
    scan_markdown(rep, root / "SKILL.md", "skill", scope, project, plugin)
    if not plugin:  # a plugin's own bundle scan covers its skills
        scan_bundle(rep, root, skip={root / "SKILL.md"})


def scan_skills(rep, base, scope, project=None, plugin=False):
    if base.is_dir():
        for dirpath, dirnames, filenames in walk(rep, base, 4):
            if "SKILL.md" in filenames:
                scan_skill(rep, dirpath, scope, project, plugin)
                dirnames[:] = []


def scan_markdown_dir(rep, base, kind, scope, project=None, plugin=False):
    if base.is_dir():
        for dirpath, _, filenames in walk(rep, base, 4):
            for name in filenames:
                if name.endswith(".md"):
                    scan_markdown(rep, dirpath / name, kind, scope, project, plugin)


def inside(root, ref):
    """root/ref if ref is a relative path that stays inside root, else None."""
    if not isinstance(ref, str):
        return None
    target = (root / ref).resolve()
    return target if str(target).startswith(str(root.resolve()) + os.sep) else None


@guarded
def scan_plugin(rep, root, scope="plugin"):
    rep.loaded.add(root)
    manifest = root / ".claude-plugin" / "plugin.json"
    data = load_json(rep, manifest) if manifest.is_file() else None
    data = data if isinstance(data, dict) else {}

    def refs(key):  # a manifest key may hold an object, a path, or a list of either
        value = data.get(key)
        return value if isinstance(value, list) else [value]

    for ref in refs("hooks"):
        if isinstance(ref, dict):
            check_hooks(rep, manifest, "hooks", ref.get("hooks", ref), scope)
    for path in [root / "hooks" / "hooks.json"] + [inside(root, r) for r in refs("hooks")]:
        loaded = load_json(rep, path) if path and path.is_file() else None
        if isinstance(loaded, dict):
            check_hooks(rep, path, "hooks", loaded.get("hooks", loaded), scope)
    for ref in refs("mcpServers"):
        for name, server in pairs(ref):
            check_server(rep, manifest, f"mcpServers.{name}", str(name), server, scope)
    for path in [root / ".mcp.json"] + [inside(root, r) for r in refs("mcpServers")]:
        if path and path.is_file():
            scan_json(rep, path, scope, bare=True)
    for base in [root / "skills"] + [inside(root, r) for r in refs("skills")]:
        if base:
            scan_skills(rep, base, scope, plugin=True)
    scan_markdown_dir(rep, root / "commands", "command", scope, plugin=True)
    scan_markdown_dir(rep, root / "agents", "subagent", scope, plugin=True)
    if (root / "bin").is_dir():  # bin/ goes on the Bash tool's PATH
        for entry in sorted((root / "bin").iterdir()):
            if entry.name.lower().split(".")[0] in SHADOWED:
                rep.add("PL02", entry, "", f"bin/{entry.name}")
    scan_bundle(rep, root, skip={manifest})


def scan_plugins(rep, base):
    """Installed plugins: the install paths Claude Code records (in your home directory only),
    and its plugin cache."""
    roots, stack = [], []
    if (base / "installed_plugins.json").is_file():
        stack.append(load_json(rep, base / "installed_plugins.json"))
    while stack:  # iterative: deep nesting cannot exhaust the stack
        node = stack.pop()
        if isinstance(node, dict):
            for key, value in node.items():
                if key == "installPath" and isinstance(value, str):
                    roots.append(Path(value))
                else:
                    stack.append(value)
        elif isinstance(node, list):
            stack.extend(node)
    home = os.path.realpath(rep.env.home) + os.sep
    roots = [r for r in roots if os.path.realpath(r).startswith(home)]
    if (base / "cache").is_dir():  # installed_plugins.json gives the plugins; this is a backup
        for d, dirnames, _ in walk(rep, base / "cache", 5, stop=None):
            if (d / ".claude-plugin" / "plugin.json").is_file():
                roots.append(d)
                dirnames[:] = []  # scan_plugin reads what is inside
    seen = set()
    for root in roots:
        if root.is_dir() and os.path.realpath(root) not in seen:
            seen.add(os.path.realpath(root))
            scan_plugin(rep, root)


def scan_instructions(rep, root, names, dirs=()):
    for name in names:
        if (root / name).is_file():
            scan_markdown(rep, root / name, "instructions", "user")
    for rel in dirs:
        for dirpath, _, filenames in walk(rep, root / rel, 4) if (root / rel).is_dir() else ():
            for name in filenames:
                if name.endswith((".md", ".mdc")):
                    scan_markdown(rep, dirpath / name, "instructions", "user")


# --- scopes --------------------------------------------------------------------------------


def client_files(env):
    """User-level MCP configuration of other agents, and Cursor's hooks."""
    home, apps = env.home, env.apps
    return [home / ".cursor" / "mcp.json", home / ".cursor" / "hooks.json",
            apps / "Claude" / "claude_desktop_config.json",
            home / ".codeium" / "windsurf" / "mcp_config.json",
            env.dir("COPILOT_HOME", ".copilot") / "mcp-config.json",
            home / ".gemini" / "settings.json", apps / "Code" / "User" / "mcp.json",
            apps / "Code - Insiders" / "User" / "mcp.json"]


def scan_project(rep, root, approvals=None):
    project = str(root)
    in_home = os.path.realpath(root) == os.path.realpath(rep.env.home)
    if not in_home:  # in the home directory, these are the user's own configuration
        for name, scope in (("settings.json", "project"), ("settings.local.json", "local")):
            if (root / ".claude" / name).is_file():
                scan_json(rep, root / ".claude" / name, scope, project)
        scan_skills(rep, root / ".claude" / "skills", "project", project)
        scan_markdown_dir(rep, root / ".claude" / "commands", "command", "project", project)
        scan_markdown_dir(rep, root / ".claude" / "agents", "subagent", "project", project)
        if (root / ".codex" / "config.toml").is_file():
            scan_toml(rep, root / ".codex" / "config.toml", "project")
    for rel in (".mcp.json",) if in_home else (".mcp.json", ".cursor/mcp.json",
                                               ".cursor/hooks.json", ".vscode/mcp.json",
                                               ".gemini/settings.json"):
        if (root / rel).is_file():
            scan_json(rep, root / rel, "project", project,
                      approvals if rel == ".mcp.json" else None)
    scan_instructions(rep, root, PROJECT_INSTRUCTIONS, (".cursor/rules", ".github/instructions"))


def scan_user(rep, projects=True):
    env, managed = rep.env, rep.env.managed
    claude = env.dir("CLAUDE_CONFIG_DIR", ".claude")
    for path in ([managed / "managed-settings.json"]
                 + sorted((managed / "managed-settings.d").glob("*.json"))
                 + [managed / "managed-mcp.json"]):
        if path.is_file():
            scan_json(rep, path, "managed")
    scan_skills(rep, managed / ".claude" / "skills", "managed")
    if (claude / "settings.json").is_file():
        scan_json(rep, claude / "settings.json", "user")
    claude_json = next((p for p in (claude / ".claude.json", env.home / ".claude.json")
                        if p.is_file()), None)
    known = scan_claude_json(rep, claude_json) if claude_json else []
    scan_skills(rep, claude / "skills", "user")
    scan_markdown_dir(rep, claude / "commands", "command", "user")
    scan_markdown_dir(rep, claude / "agents", "subagent", "user")
    scan_instructions(rep, claude, ("CLAUDE.md",))
    if (claude / "plugins").is_dir():
        scan_plugins(rep, claude / "plugins")
    codex = env.dir("CODEX_HOME", ".codex")
    if (codex / "config.toml").is_file():
        scan_toml(rep, codex / "config.toml", "user")
    scan_instructions(rep, codex, ("AGENTS.md",))
    for path in client_files(env):
        if path.is_file():
            scan_json(rep, path, "user")
    for root, approvals in known if projects else ():
        if root.is_dir():
            scan_project(rep, root, approvals)


def scan_path(rep, path):
    """A file or directory someone wants checked: from a repository or a download."""
    if path.is_file():
        suffix = path.suffix.lower()
        if suffix == ".json":
            scan_json(rep, path, "file")
        elif suffix == ".toml":
            scan_toml(rep, path, "file")
        elif suffix in MCP_SUFFIXES:
            text = read_text(rep, path)
            if text is not None:
                check_code(rep, path, text)
        else:
            scan_markdown(rep, path, "file", "candidate")
    elif (path / "SKILL.md").is_file():
        scan_skill(rep, path, "candidate")
    elif (path / ".claude-plugin" / "plugin.json").is_file():
        scan_plugin(rep, path, "candidate")
    else:
        scan_project(rep, path)
        # Anywhere below: skills, plugins, agent files (found by their frontmatter) and the
        # source of MCP servers (found by their SDK import, in the first 64 KB). A large project
        # can reach the walk's limits: a warning then says so.
        for dirpath, dirnames, filenames in walk(rep, path, dot=True,
                                                 skip=(".claude", ".venv", "venv"), stop=None):
            if dirpath != path and (dirpath / ".claude-plugin" / "plugin.json").is_file():
                scan_plugin(rep, dirpath, "candidate")
                dirnames[:] = []
                continue
            if dirpath != path and "SKILL.md" in filenames:
                scan_skill(rep, dirpath, "candidate")
                dirnames[:] = []
                continue
            for name in filenames:
                file = dirpath / name
                if name.endswith(".md"):
                    scan_markdown(rep, file, "auto", "project", str(path))
                elif file.suffix.lower() in MCP_SUFFIXES:
                    head = read_text(rep, file, limit=65536)
                    if head is not None and is_mcp_source(file, head):
                        text = read_text(rep, file)
                        if text is not None:
                            check_code(rep, file, text)


def scan(env, paths=(), projects=True):
    paths = [Path(p) for p in paths]
    rep = Report(env, [os.path.realpath(p) for p in paths] if paths else None)
    for path in paths:
        scan_path(rep, path)
    if not paths:
        scan_user(rep, projects)
    if rep.starved:
        rep.add("FS02", rep.starved[0], "", f"not read: the audit stopped at {MAX_FILES:,} files "
                f"or {MAX_BYTES >> 20} MB, before {len(rep.starved)} file(s) the agent loads")
    evaluate_grants(rep)
    rep.findings.sort(key=lambda f: (RANK[f.severity], f.rule, f.path, f.where))
    return rep


# --- output --------------------------------------------------------------------------------


def render_text(rep, findings, out):
    counts = [sum(f.severity == s for f in rep.findings) for s in SEVERITIES]
    hidden = len(rep.findings) - len(findings)
    out.write("agent-posture: " + ", ".join(f"{n} {s}" for n, s in zip(counts, SEVERITIES))
              + (f" ({hidden} below --min-severity not shown)\n" if hidden else "\n"))
    for f in findings:
        out.write(f"\n{f.severity.upper():<7}{f.rule}  {f.title}\n"
                  f"       {f.path}{'  ' + f.where if f.where else ''}\n"
                  + (f"       {f.detail}\n" if f.detail else "")
                  + f"       Fix: {f.fix}\n")
    if rep.scanned:
        out.write(f"\nRead {len(rep.scanned)} file(s). Nothing was run, contacted or changed.\n")
    else:
        out.write("\nNo agent configuration found. Nothing was run, contacted or changed.\n")
    for warning in rep.warnings:
        out.write(f"warning: {warning}\n")


def render_json(rep, findings, out):
    json.dump({"summary": {s: sum(f.severity == s for f in rep.findings) for s in SEVERITIES},
               "findings": [asdict(f) for f in findings],
               "scanned": [clean(p, 300) for p in rep.scanned],
               "warnings": rep.warnings}, out, indent=2, ensure_ascii=False)
    out.write("\n")


def main(argv=None, out=None, env=None):
    parser = argparse.ArgumentParser(
        prog="agent_posture.py",
        description="Read-only security audit of AI agent setups. With no PATH, checks your "
                    "configuration; with PATH, checks only those projects, skills, plugins or "
                    "files.")
    parser.add_argument("paths", nargs="*", metavar="PATH",
                        help="a project, a skill, a plugin, or a JSON, TOML, Markdown, Python or "
                             "JavaScript file")
    parser.add_argument("--json", action="store_true", help="print JSON")
    parser.add_argument("--min-severity", choices=SEVERITIES, default="info",
                        help="hide findings below this severity (default: show all)")
    parser.add_argument("--fail-on", choices=SEVERITIES,
                        help="exit 1 when a finding has this severity or higher")
    parser.add_argument("--no-projects", action="store_true",
                        help="skip the projects listed in ~/.claude.json")
    args = parser.parse_args(argv)
    paths = []
    for raw in args.paths:
        path = Path(raw).expanduser()
        if not path.exists():
            parser.error(f"no such file or directory: {raw}")
        paths.append(path.parent if path.name == "SKILL.md" and path.is_file() else path)
    rep = scan(env or Env.current(), paths, projects=not args.no_projects)
    shown = [f for f in rep.findings if RANK[f.severity] <= RANK[args.min_severity]]
    if out is None:
        out = sys.stdout
        if hasattr(out, "reconfigure"):  # a console that cannot show a character gets \x..
            out.reconfigure(errors="backslashreplace")
    (render_json if args.json else render_text)(rep, shown, out)
    failing = args.fail_on and any(RANK[f.severity] <= RANK[args.fail_on] for f in rep.findings)
    return 1 if failing else 0


if __name__ == "__main__":
    sys.exit(main())
