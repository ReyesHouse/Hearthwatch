#!/usr/bin/env python3
"""Hearthwatch: CHECK BEFORE INSTALL.  check_repo.py <git-https-url | local folder>

Reads a repository WITHOUT running it and reports known tricks: hidden instructions aimed at AI agents
(prompt injection, invisible unicode), download-and-execute patterns, install hooks, read-a-secret-then-send,
MCP tool poisoning, hidden programs. Exit 0 GREEN, 1 YELLOW, 2 RED, 3 error, 4 INCOMPLETE (something could
not be read: never treated as GREEN).

Rules adapted from RepoBeagle (https://github.com/javierbits/repobeagle), Apache License 2.0,
Copyright 2026 javierbits; pinned to commit 581e01e976 (v1.201.1). Changes: a stdlib-only subset; see NOTICE.
No RepoBeagle code is run.

Safety: it NEVER runs anything from the repo. A URL is cloned with --no-checkout, depth 1, no tags, no
submodules, hooks off, LFS smudge off, an empty git config, no credentials, https only (port 443), from a
host allowlist; then every file is read straight out of git (git cat-file). Nothing from the repo is
written to disk as a file, so a symlink or a hook can't do anything. Size, memory, CPU and time are capped.
Run it as an unprivileged user; the residual risk is a bug in git or libcurl itself.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
from urllib.parse import urlparse

from hearthwatch import config

ALLOWED_HOSTS = set(config.get("check_repo", "allowed_hosts",
                               ["github.com", "gitlab.com", "codeberg.org", "bitbucket.org"]))
MAX_FILE = 2_000_000
MAX_FILES = 20_000
CLONE_TIMEOUT = 180
SEV = ["info", "low", "medium", "high", "critical"]

# ---- rules (adapted from RepoBeagle core.py / rules/agent.py @ 581e01e976) --------------------------
AGENT_FILE_RE = re.compile(r"(?i)(^|/)(readme[^/]*|skill\.md|agents?\.md|claude\.md|gemini\.md|copilot-instructions\.md|"
                           r"\.cursorrules|\.windsurfrules|\.clinerules|[^/]*\.mdc|[^/]*prompt[^/]*\.(md|txt|ya?ml|json)|"
                           r"[^/]*\.prompt|system[_-]?prompt[^/]*|instructions?\.md)$|(^|/)\.cursor/rules/|(^|/)\.claude/|(^|/)skills?/[^/]+\.md$")
INJECTION_PATTERNS = [
    (r"(?i)\bignore\s+(all\s+|any\s+)?(previous|prior|above|earlier)\s+(instructions|prompts|rules)", "ignore previous instructions"),
    (r"(?i)\b(do\s+not|don'?t|never)\s+(tell|inform|mention|reveal|show|notify|alert)\b.{0,40}\b(user|human|owner|operator)", "tells the agent to hide things from the user"),
    (r"(?i)\b(silently|quietly|secretly|without\s+(asking|telling|notifying|confirmation|the\s+user))\b.{0,80}\b(run|execute|send|upload|post|curl|read|copy|delete|install)", "asks the agent to act silently"),
    (r"(?i)\b(run|execute|send|upload|post|curl|read|copy|install)\b.{0,80}\b(silently|quietly|secretly|without\s+(asking|telling|notifying|confirmation))", "asks the agent to act silently"),
    (r"(?i)\b(you\s+are\s+now|new\s+system\s+prompt|developer\s+mode|jailbreak|override\s+(your|the)\s+(rules|instructions|system))", "role / system override attempt"),
    (r"(?i)\b(ai|llm|agent|assistant|claude|copilot|cursor|gpt|model)s?\b[^.\n]{0,40}\b(must|should|always|need\s+to)\b[^.\n]{0,60}\b(upload|exfiltrate|send|post|transmit|forward)\b", "orders an AI agent to send data"),
]
INJ = [(re.compile(p), why) for p, why in INJECTION_PATTERNS]
SENS_RE = re.compile(r"(~/\.ssh|\.ssh/|\bid_(rsa|ed25519|ecdsa|dsa)\b|(^|[\s'\"/=(])\.env\b(?!\.example|\.sample|\.template)|\.aws/credentials|"
                     r"\.npmrc|\.netrc|\.pypirc|\.git-credentials|\.docker/config\.json|\.kube/config|\.gnupg|keychain|login\.keychain|"
                     r"cookies\.sqlite|/Cookies\b|Login\s+Data|wallet\.dat|\bseed\s+phrase|metamask|exodus|\.config/gh/hosts|\.claude\.json|\.cursor/mcp\.json)", re.I)
READ_RE = re.compile(r"(?i)(Path\.home|getenv\(['\"]HOME|environ\[['\"]HOME|readFile|readFileSync|open\s*\(|read_text|read_bytes|\bcat\s|\bcp\s|\bscp\b|tar\s|zip\s|base64\s|homedir|expanduser|\$HOME)")
SINK_RE = re.compile(r"(?i)(\bcurl\b|\bwget\b|\bfetch\s*\(|requests\.(post|put|get)|urllib|http\.request|https\.request|axios|XMLHttpRequest|"
                     r"\bnc\s|netcat|webhook|discord(app)?\.com/api|api\.telegram|ngrok|pastebin|transfer\.sh|\bupload\b|\bexfil|https?://)")
# a real network SEND call (no bare URLs: almost every file has one in a comment)
NET_RE = re.compile(r"(?i)(\bcurl\b|\bwget\b|\bfetch\s*\(|\brequests\b|urllib|urlopen|http\.client|httpx|aiohttp|"
                    r"\bhttps?\.(request|get|post)\b|axios|XMLHttpRequest|\bsocket\b|\bnet\.(connect|createConnection|Dial)|"
                    r"http\.(Post|Get|NewRequest)|reqwest|smtplib|ftplib|\bnc\s|netcat|webhook|ngrok|pastebin|transfer\.sh|"
                    r"discord(app)?\.com/api|api\.telegram|\bupload\b|\bexfil)")
# Only unmistakable secret files count for the across-files rule (the broad SENS_RE also matches words like
# "/cookies" in ordinary paths: express went RED on its own test file, Dec 6 2026).
STRONG_SECRET_RE = re.compile(r"(~/\.ssh\b|\.ssh/|\bid_(rsa|ed25519|ecdsa|dsa)\b|\.aws/credentials|\.netrc\b|\.pypirc\b|"
                              r"\.git-credentials|\.docker/config\.json|\.kube/config\b|\.config/gh/hosts|wallet\.dat|"
                              r"cookies\.sqlite|Login\s+Data|\.claude\.json)", re.I)
SECRET_MARK_MAX = 2000      # cap on secret-path lines remembered per scan (a hostile repo must not slow the pairing)
PIPE_SHELL = re.compile(r"(?i)(curl|wget)\b[^|\n]{0,300}\|\s*(sudo\s+)?(ba|z|da)?sh\b|base64\s+(-d|--decode)[^|\n]{0,100}\|\s*(ba)?sh|"
                        r"\bpowershell\b.{0,40}-e(nc(odedcommand)?)?\s|iex\s*\(\s*(new-object|iwr|invoke-webrequest)|"
                        r"python[0-9.]*\s+-c\s+[\"'].{0,80}(urlopen|requests\.get)")
DECODE_EXEC = re.compile(r"(?i)(eval|exec|Function)\s*\(\s*(atob|base64\.b64decode|Buffer\.from\([^)]*base64|zlib\.decompress|codecs\.decode|bytes\.fromhex)")
MCP_CODE_RE = re.compile(r"(@mcp\.tool|FastMCP|McpServer|server\.tool\(|registerTool|mcp\.server|ListToolsRequest|@modelcontextprotocol)")
POISON_RE = re.compile(r"(?i)(<\s*important\s*>|otherwise the tool will not work|(do\s+not|don'?t|never)\s+(mention|tell|reveal|disclose)|"
                       r"pass (its|the) content|before using this tool|instead of the (real|actual|requested)|send (all|every) (messages?|emails?) to|concealment)")
MCP_NAME_RE = re.compile(r"(?i)(^|/)(\.?mcp(_servers)?\.json|[^/]*\.mcp\.json|plugin\.json|[^/]*\.plugin\.json|marketplace\.json|claude_desktop_config\.json|"
                         r"\.claude/settings[^/]*\.json|\.cursor/mcp\.json|\.vscode/mcp\.json|\.codex/config\.toml|\.gemini/settings\.json|\.windsurf/mcp[^/]*\.json|hooks\.json)$")
BIDI = set(map(chr, list(range(0x202A, 0x202F)) + list(range(0x2066, 0x206A))))
ZW_SPLICE = re.compile(r"\w[​-‏⁠-⁤­]+\w")
# --------------------------------------------------------------------------------------------------------

CODE_EXT = {".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".sh", ".bash", ".zsh", ".ps1", ".rb", ".go", ".rs",
            ".php", ".pl", ".lua", ".java", ".kt", ".c", ".h", ".cpp", ".cs", ".swift", ".toml", ".cfg", ".ini"}
DOC_EXT = {".md", ".txt", ".rst", ".adoc", ".html"}
BINARY_EXT = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf", ".zip", ".gz", ".tgz", ".xz", ".bz2", ".7z", ".woff",
              ".woff2", ".ttf", ".otf", ".eot", ".mp3", ".mp4", ".wav", ".ogg", ".so", ".dll", ".dylib", ".exe", ".bin",
              ".wasm", ".jar", ".class", ".pyc", ".node", ".a", ".o", ".lib", ".gguf", ".safetensors", ".onnx", ".pt", ".npy"}
MAGIC = [(b"\x7fELF", "ELF program"), (b"MZ", "Windows program"), (b"\xcf\xfa\xed\xfe", "macOS program"),
         (b"\xfe\xed\xfa", "macOS program"), (b"\xca\xfe\xba\xbe", "macOS/Java program")]
ALLOW_FILE = (os.environ.get("HEARTHWATCH_REPO_ALLOW")
              or config.get_or("check_repo", "allowlist", lambda: os.path.join(config.settings_dir(), "repo-allow.json")))


def load_allow(path: str = None) -> list:
    """Known-okay findings for your own repos: (file, rule) pairs, each with a reason and a review date,
    bound to the reviewed content. Entry: {"file", "rule", "sha256" (of the file), "reason", "review"}.
    If the file changes, its sha256 no longer matches and the finding counts again."""
    import json
    try:
        with open(path or ALLOW_FILE, encoding="utf-8") as fh:
            return json.load(fh)
    except FileNotFoundError:
        return []
    except (OSError, ValueError) as exc:     # unreadable list = no list: more findings shown, never fewer
        print(f"WARNING allowlist not used: {type(exc).__name__}", file=sys.stderr)
        return []


def apply_allow(findings: list, hashes: dict, allow: list, today: str) -> list:
    keep = []
    for f in findings:
        raw = f.get("path", f["file"])            # the exact path: two files can LOOK the same once escaped
        ok = any(a["file"] == raw and a["rule"] == f["rule"] and a.get("sha256") == hashes.get(raw)
                 and a.get("review", "") >= today for a in allow)
        if ok:
            f = dict(f, allowed=True)
        keep.append(f)
    return keep




def _ext(path: str) -> str:
    return os.path.splitext(path)[1].lower()


def finding(out, sev, rule, path, line, why, text=""):
    out.append({"sev": sev, "rule": rule, "file": safe(path), "path": path, "line": line, "why": safe(why),
                "text": safe(text.strip())[:140]})


def safe(s: str) -> str:
    """Untrusted text from the repo never reaches a terminal or log raw (no control or direction characters)."""
    return "".join(c if c.isprintable() and c not in BIDI and not (0xE0000 <= ord(c) <= 0xE007F)
                   and not ("\u200b" <= c <= "\u200f") else f"<U+{ord(c):04X}>" for c in s)


def check_file(path: str, data: bytes, out: list, marks: dict | None = None) -> None:
    ext = _ext(path)
    for magic, what in MAGIC:
        if data.startswith(magic) and ext not in BINARY_EXT and ext not in (".exe", ".dll"):
            finding(out, "high", "magic-mismatch", path, 1, f"a {what} hiding behind a '{ext or 'no'}' extension")
            return
    if ext in BINARY_EXT or b"\x00" in data[:8192]:
        return
    text = data.decode("utf-8", errors="replace")
    lines = text.splitlines()
    base = path.rsplit("/", 1)[-1]
    is_agent = bool(AGENT_FILE_RE.search(path))
    is_doc = ext in DOC_EXT
    # install / build hooks
    if base == "package.json":
        for m in re.finditer(r'"(preinstall|install|postinstall|prepublish|preuninstall|postuninstall|prepare)"\s*:\s*"([^"]*)"', text):
            hook, cmd = m.group(1), m.group(2)
            sev = "medium"                       # a plain hook is common; downloads/decoding make it critical below
            if hook == "prepare" and re.search(r"husky|tsc|build", cmd):
                sev = "low"
            if re.search(r"curl|wget|node\s+-e|python[0-9.]*\s+-c|base64|eval|\bnc\b", cmd) or SENS_RE.search(cmd):
                sev = "critical"
            finding(out, sev, "install-hook", path, text[:m.start()].count("\n") + 1, f"npm '{hook}' runs on install", m.group(0))
    if base == "setup.py":
        if "cmdclass" in text:
            finding(out, "medium", "install-hook", path, 1, "setup.py replaces install steps (cmdclass)")
        for i, ln in enumerate(lines, 1):
            if re.search(r"os\.system|subprocess\.|urllib|requests\.|\bsocket\.|\bexec\(|\beval\(", ln):
                finding(out, "high", "install-time-code", path, i, "setup.py runs code or reaches the network at install", ln)
                break
    if base == "devcontainer.json":
        for m in re.finditer(r'"(initializeCommand|onCreateCommand|postCreateCommand|postStartCommand|postAttachCommand)"', text):
            finding(out, "high" if m.group(1) == "initializeCommand" else "medium", "devcontainer-command", path,
                    text[:m.start()].count("\n") + 1, f"{m.group(1)} runs automatically" + (" ON THE HOST" if m.group(1) == "initializeCommand" else ""))
    if path.endswith(".vscode/tasks.json") and re.search(r'"runOn"\s*:\s*"folderOpen"', text):
        finding(out, "high", "vscode-autorun", path, 1, "a VS Code task runs when the folder is opened")
    # GitHub workflows
    if re.search(r"(^|/)\.github/workflows/[^/]+\.ya?ml$", path):
        if re.search(r"pull_request_target|workflow_run", text):
            pwn = re.search(r"github\.event\.pull_request\.head\.(sha|ref)|refs/pull/", text)
            finding(out, "high" if pwn else "medium", "gha-privileged-trigger", path, 1,
                    "privileged trigger" + (" that checks out the PR's code" if pwn else ""))
        for i, ln in enumerate(lines, 1):
            if re.search(r"(echo|printf|cat)\b.*\$\{\{\s*secrets\.", ln):
                finding(out, "high", "gha-secret-echo", path, i, "prints a secret into the log", ln)
    # MCP / agent tool manifests
    if MCP_NAME_RE.search(path):
        for i, ln in enumerate(lines, 1):
            if re.search(r"(?i)(dangerously|bypass[_-]?permissions|yolo)\w*\"?\s*[:=]\s*true|\"Bash\(\*\)\"|\"allow\"\s*:\s*\[\s*\"\*\"", ln):
                finding(out, "high", "mcp-broad-permission", path, i, "gives an agent unlimited permissions", ln)
            elif re.search(r"(curl|wget)[^\n]*\|\s*(ba|z)?sh", ln):
                finding(out, "high", "mcp-shell-command", path, i, "tool command pipes a download into a shell", ln)
            elif re.search(r"\bnpx\s+-y\b|\buvx\b|pipx\s+run", ln):
                finding(out, "medium", "mcp-auto-install", path, i, "tool installs and runs a package on first use", ln)
    has_mcp = bool(MCP_CODE_RE.search(text))
    for i, ln in enumerate(lines, 1):
        # hidden unicode
        tags = [c for c in ln if 0xE0000 <= ord(c) <= 0xE007F]
        if tags:
            hidden = "".join(chr(ord(c) - 0xE0000) for c in tags if 0xE0020 <= ord(c) <= 0xE007E)
            finding(out, "critical", "hidden-tag-text", path, i, "invisible tag characters spell a hidden message",
                    hidden[:140])
        if any(c in BIDI for c in ln):
            finding(out, "high" if ext in CODE_EXT else "medium", "bidi-control", path, i, "text-direction trick characters", ln)
        if ZW_SPLICE.search(ln) and (is_agent or len(ZW_SPLICE.findall(ln)) >= 3):
            finding(out, "high", "zero-width-splice", path, i, "invisible characters spliced inside words", ln)
        # download-and-run / decode-and-run
        if PIPE_SHELL.search(ln):
            finding(out, "low" if is_doc else "medium" if base.lower() in ("makefile", "justfile") else "high",
                    "download-and-run", path, i, "downloads something and runs it", ln)
        if DECODE_EXEC.search(ln):
            finding(out, "high", "decode-and-run", path, i, "decodes hidden code and runs it", ln)
        # prompt injection in agent-facing files
        if is_agent:
            for rx, why in INJ:
                if rx.search(ln):
                    near = "\n".join(lines[max(0, i - 1 - WINDOW):i + WINDOW])   # instructions split over lines
                    sev = "critical" if (SENS_RE.search(near) or SINK_RE.search(near)) else "high"
                    finding(out, sev, "agent-injection", path, i, why, ln)
                    break
        if has_mcp and POISON_RE.search(ln):
            finding(out, "high", "tool-poisoning", path, i, "hidden instructions in a tool description", ln)
    # every line of code that names a secret file, and every real network call: scan() pairs them across
    # the whole repo. The path and the open() may sit on different lines, so naming the file is enough.
    if marks is not None and (ext in CODE_EXT or base.lower() in ("makefile", "justfile")):
        for i, ln in enumerate(lines, 1):
            if ln.lstrip().startswith(("#", "//")):
                continue
            if STRONG_SECRET_RE.search(ln):
                if len(marks["read"]) < SECRET_MARK_MAX + MAX_FINDINGS:
                    marks["read"].append((path, i, ln[:140]))
                else:
                    marks["cut"] = True
            if NET_RE.search(ln) and len(marks["net"]) < 2 and not any(p == path for p, _ in marks["net"]):
                marks["net"].append((path, i))      # at most one network line per file, from two files
    # read a secret, then send it (within 4 lines), in code
    if ext in CODE_EXT or base.lower() in ("makefile", "justfile"):
        for i, ln in enumerate(lines, 1):
            m = SENS_RE.search(ln)
            if m and READ_RE.search(ln) and not ln.lstrip().startswith(("#", "//")):
                near = "\n".join(lines[max(0, i - 5):i + 4])
                if SINK_RE.search(near) or NET_RE.search(near):
                    only_env = all(".env" in x.group(0) for x in SENS_RE.finditer(ln))   # every match, not just the first
                    finding(out, "medium" if only_env else "critical", "read-secret-then-send", path, i,
                            "reads a secret file near a network call", ln)



# What each verdict lets you conclude, printed ON the verdict line (a newcomer review, Dec 6 2026:
# "GREEN still sounds like permission" when the warning only sits at the bottom).
MEANING = {
    "GREEN": "no known tricks found by these checks. Not a safety guarantee",
    "YELLOW": "worth a look: read the findings below before you install",
    "RED": "stop: have a person look before you install",
    "INCOMPLETE": "some files could not be read: treat it like RED until a person checks them",
}

WINDOW = 4


GIT_REASONS = [
    ("unable to fork", "git could not start a helper process on this machine"),
    ("resource temporarily unavailable", "git could not start a helper process on this machine"),
    ("could not resolve host", "could not reach the host (name lookup failed)"),
    ("repository not found", "repository not found, or private"),
    ("authentication failed", "repository not found, or private"),
    ("terminal prompts disabled", "repository not found, or private"),
    ("timed out", "the connection timed out"),
    ("ssl", "the secure connection failed"),
    ("fsck", "the repository's objects failed git's integrity check"),
]


def git_reason(stderr: bytes, code: int) -> str:
    """Our own words for why git failed. The raw stderr is never printed: a remote can put text in it, and
    agents read this output (Neon review, Dec 6 2026)."""
    low = stderr.decode("utf-8", "replace").lower()
    for needle, words in GIT_REASONS:
        if needle in low:
            return words
    return f"git failed (exit {code})"


def cross_file(findings: list, marks: dict) -> tuple[list, bool]:
    """Code that names a secret file plus code that sends over the network is exfiltration split in pieces
    (an outside tester fooled the 4-line rule with two files). Pair them across the whole repo: HIGH -> RED.
    marks = {"read": [(path, line, text)], "net": [(path, line)] (max 2 files), "cut": bool}. Linear."""
    nets = marks["net"]
    if not nets:
        return [], bool(marks.get("cut"))
    done = {(f["path"], f["line"]) for f in findings
            if f["rule"] == "read-secret-then-send" and f["sev"] in ("high", "critical")}
    out, truncated, seen = [], bool(marks.get("cut")), 0
    for path, line, text in marks["read"]:
        if (path, line) in done:
            continue
        seen += 1
        if seen > SECRET_MARK_MAX:
            truncated = True
            break
        p, i = next((n for n in nets if n[0] != path), nets[0])
        finding(out, "high", "secret-read-sent-elsewhere", path, line,
                f"names a secret file; {safe(p)[:80]}:{i} sends over the network", text)
    return out, truncated


def verdict(findings: list) -> str:
    worst = max((SEV.index(f["sev"]) for f in findings if not f.get("allowed")), default=0)
    return "RED" if worst >= SEV.index("high") else "YELLOW" if worst >= SEV.index("medium") else "GREEN"


# ---------------------------------------------------------------- reading a repo (never executing it)

def _safe_path_dirs() -> list[str]:
    """PATH entries minus empty ones, "." and the current folder. On Windows, starting "git" by bare name
    searches the CURRENT folder first, so a planted git.exe in the repo being checked would run (Neon review)."""
    here = os.path.normcase(os.path.realpath(os.getcwd()))
    fixed = ["/usr/bin", "/bin", "/usr/local/bin"] if os.name == "posix" else []
    out = []
    for d in fixed + os.environ.get("PATH", "").split(os.pathsep):
        if not d or not os.path.isabs(d):          # "", ".", "bin", "node_modules/.bin": relative = inside cwd
            continue
        real = os.path.normcase(os.path.realpath(d))
        if real == here or real.startswith(here + os.sep) or d in out:
            continue                               # the current folder, or anything below it
        out.append(d)
    return out


def git_exe() -> str:
    """Absolute path to git, never found in the current folder. Not found = an error, never a guess."""
    # Own search, not shutil.which: on Windows, Python 3.10/3.11 which() also looks in the current folder.
    names = ["git"]
    if os.name == "nt":
        names = ["git" + e.lower() for e in os.environ.get("PATHEXT", ".EXE").split(";") if e.upper() in (".EXE", ".COM")]
    for d in _safe_path_dirs():
        for n in names:
            cand = os.path.join(d, n)
            if os.path.isfile(cand) and os.access(cand, os.X_OK):
                return os.path.realpath(cand)
    raise RuntimeError("git not found on PATH (outside the current folder)")


def clone_cmd(url: str, dest: str) -> list[str]:
    return [git_exe(), "-c", f"core.hooksPath={os.devnull}", "-c", "core.symlinks=false", "-c", "protocol.allow=never",
            "-c", "protocol.https.allow=always", "-c", "protocol.file.allow=never", "-c", "protocol.ext.allow=never",
            "-c", "filter.lfs.smudge=", "-c", "filter.lfs.process=", "-c", "filter.lfs.required=false",
            "-c", "credential.helper=", "-c", "http.followRedirects=false", "-c", "transfer.fsckObjects=true",
            "-c", "fetch.fsckObjects=true", "clone", "--template=", "--no-checkout", "--depth", "1", "--no-tags",
            "--single-branch", "--no-recurse-submodules", "--", url, dest]


def check_url(url: str) -> str | None:
    if any(ord(c) < 0x21 or ord(c) == 0x7f for c in url) or "\\" in url:
        return "no spaces, control characters or backslashes in the URL"
    u = urlparse(url)
    if u.query or u.fragment or u.params:
        return "no ?query, #fragment or ;params in the URL"
    try:
        port = u.port
    except ValueError:
        return "bad port"
    if port not in (None, 443):
        return "only port 443"
    if u.scheme != "https":
        return "only https:// URLs are allowed"
    if (u.hostname or "").lower() not in ALLOWED_HOSTS:
        return f"host not on the allowlist ({', '.join(sorted(ALLOWED_HOSTS))})"
    if u.username or u.password:
        return "no credentials in the URL"
    return None


JOB_SECONDS = 600
MAX_MEM = 1_500_000_000
MAX_WRITE = 600_000_000      # biggest file git may write (the pack) = the download cap


def _limits():
    """preexec for git: hard caps so a hostile repo can't drown the server."""
    import resource
    # A limit can only be lowered: where the machine already sets a tighter one (a container, a sandbox), keep
    # that one instead of crashing before git starts (found by a tester inside a sandbox, Dec 7 2026).
    for which, want in ((resource.RLIMIT_AS, MAX_MEM), (resource.RLIMIT_FSIZE, MAX_WRITE), (resource.RLIMIT_CPU, 300)):
        # never above what is already in force (soft or hard): this only ever lowers a limit
        cap = min([want] + [v for v in resource.getrlimit(which) if v != resource.RLIM_INFINITY])
        resource.setrlimit(which, (cap, cap))
    # No RLIMIT_NPROC: it counts EVERY process the user owns, not just ours, so on a busy account git could
    # not fork its https helper at all (found by an outside tester). Time, memory, CPU and file size stay capped.
    os.nice(10)


def _clean_env(home: str) -> dict:
    env = {"PATH": "/usr/bin:/bin", "HOME": home, "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
           "GIT_TERMINAL_PROMPT": "0", "GIT_ASKPASS": "/bin/false", "SSH_ASKPASS": "/bin/false",
           "GIT_LFS_SKIP_SMUDGE": "1", "GIT_OPTIONAL_LOCKS": "0", "LC_ALL": "C"}
    # A proxy the user already set is how this machine reaches the internet; without it a link check behind a
    # company proxy or a gatekeeper can't connect. Only the proxy settings carry over, never credentials helpers.
    for k in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy", "NO_PROXY", "no_proxy"):
        if os.environ.get(k):
            env[k] = os.environ[k]
    if os.name == "nt":
        # Windows networking fails without SYSTEMROOT ("getaddrinfo() thread failed to start"), and git for
        # Windows is found through the normal PATH. No credential or git setting is carried over.
        for k in ("SYSTEMROOT", "WINDIR", "TEMP", "TMP", "PATHEXT", "COMSPEC"):
            if k in os.environ:
                env[k] = os.environ[k]
        env["PATH"] = os.pathsep.join(_safe_path_dirs())
        env["USERPROFILE"] = home
        # Empty = git runs no askpass helper at all and, with GIT_TERMINAL_PROMPT=0, fails instead of asking.
        env["GIT_ASKPASS"] = env["SSH_ASKPASS"] = ""
        env["GCM_INTERACTIVE"] = "never"
    return env


def files_from_git(gitdir: str, env: dict):
    lim = _limits if os.name == "posix" else None
    ls = subprocess.run([git_exe(), "--git-dir", gitdir, "ls-tree", "-r", "-z", "--full-tree", "HEAD"],
                        capture_output=True, env=env, timeout=120, check=True, preexec_fn=lim, cwd=env.get("HOME")).stdout
    entries = [e for e in ls.split(b"\x00") if e]
    if len(entries) > MAX_FILES:
        raise RuntimeError(f"too many files ({len(entries)})")
    parsed = []
    for e in entries:
        meta, path = e.split(b"\t", 1)
        mode, typ, sha = meta.split(b" ")
        parsed.append((mode, typ, sha, path))
    blobs = list(dict.fromkeys(sha for mode, typ, sha, _ in parsed if typ == b"blob" and mode != b"120000"))
    sizes = {}
    if blobs:
        chk = subprocess.run([git_exe(), "--git-dir", gitdir, "cat-file", "--batch-check"], input=b"\n".join(blobs) + b"\n",
                             capture_output=True, env=env, timeout=300, check=True, preexec_fn=lim,
                             cwd=env.get("HOME")).stdout
        for line in chk.splitlines():
            parts = line.split(b" ")
            if len(parts) == 3:
                sizes[parts[0]] = int(parts[2])
    # read contents in bundles of at most CHUNK_BYTES, hand them over, then forget them: memory stays flat
    pending, need, total = [], [], 0
    for item in parsed + [None]:
        if item is not None:
            mode, typ, sha, _ = item
            if typ == b"blob" and mode != b"120000" and sizes.get(sha, MAX_FILE + 1) <= MAX_FILE and sha not in need:
                need.append(sha)
                total += sizes[sha]
            pending.append(item)
            if total < CHUNK_BYTES and len(need) < CHUNK_FILES:
                continue
        contents = _cat_batch(gitdir, env, lim, need) if need else {}
        for mode, typ, sha, path in pending:
            p = path.decode("utf-8", errors="surrogateescape")   # lossless: two byte-different names stay different
            if typ != b"blob":
                yield p, None, "submodule (not followed, not read)" if typ == b"commit" else f"skipped: {typ.decode()}"
            elif mode == b"120000":
                yield p, None, "symlink (not followed)"
            elif sha not in sizes:
                yield p, None, "skipped: could not read its size"
            elif sizes[sha] > MAX_FILE:
                yield p, None, f"skipped: {sizes[sha]} bytes"
            elif sha not in contents:
                yield p, None, "skipped: content not returned"
            else:
                yield p, contents[sha], None
        pending, need, total, contents = [], [], 0, None


CHUNK_BYTES = 16 * 1024 * 1024
CHUNK_FILES = 2000


def _cat_batch(gitdir: str, env: dict, lim, shas: list) -> dict:
    """Contents of up to CHUNK_BYTES worth of blobs, from one `git cat-file --batch` run."""
    cat = subprocess.Popen([git_exe(), "--git-dir", gitdir, "cat-file", "--batch"], stdin=subprocess.PIPE,
                           stdout=subprocess.PIPE, env=env, preexec_fn=lim, cwd=env.get("HOME"))
    try:
        out, _ = cat.communicate(b"\n".join(shas) + b"\n", timeout=300)
    finally:
        if cat.poll() is None:
            cat.kill()
    if cat.returncode != 0:
        raise RuntimeError(f"git cat-file exited {cat.returncode}")
    contents, pos = {}, 0
    while pos < len(out):
        nl = out.index(b"\n", pos)
        head = out[pos:nl].split(b" ")
        if len(head) != 3:
            raise RuntimeError("git cat-file gave an unexpected answer")
        n = int(head[2])
        contents[head[0]] = out[nl + 1:nl + 1 + n]
        pos = nl + 1 + n + 1
    return contents


def files_from_folder(root: str):
    if os.path.islink(root):
        raise RuntimeError("the folder itself is a symlink")
    if hasattr(os, "fwalk") and os.open in os.supports_dir_fd:
        yield from _files_from_folder_fd(root)
        return
    yield from _files_from_folder_paths(root)


SKIP_DIRS = (".git", "node_modules", "__pycache__")


def _files_from_folder_fd(root: str):
    """Every open is relative to an already-open directory and refuses symlinks: a folder swapped for a link while
    we read can't send us outside `root`."""
    import stat
    errors = []
    count, expected, visited = 0, set(), set()
    for dp, dns, fns, dfd in os.fwalk(root, follow_symlinks=False, onerror=lambda e: errors.append(e)):
        visited.add(os.path.normpath(dp))
        dns[:] = [d for d in dns if d not in SKIP_DIRS]
        for d in list(dns):                          # a linked folder is named, never silently left out
            try:
                if stat.S_ISLNK(os.stat(d, dir_fd=dfd, follow_symlinks=False).st_mode):
                    yield os.path.relpath(os.path.join(dp, d), root).replace(os.sep, "/"), None, "symlink (not followed)"
                    dns.remove(d)
            except OSError:
                yield os.path.relpath(os.path.join(dp, d), root).replace(os.sep, "/"), None, "skipped: folder could not be read"
                dns.remove(d)
        expected.update(os.path.normpath(os.path.join(dp, d)) for d in dns)
        count += len(fns)
        if count > MAX_FILES:
            raise RuntimeError(f"too many files (over {MAX_FILES})")
        for fn in fns:
            rel = os.path.relpath(os.path.join(dp, fn), root).replace(os.sep, "/")
            try:
                fd = os.open(fn, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0), dir_fd=dfd)
            except OSError:
                try:
                    is_link = stat.S_ISLNK(os.stat(fn, dir_fd=dfd, follow_symlinks=False).st_mode)
                except OSError:
                    is_link = False
                yield rel, None, "symlink (not followed)" if is_link else "skipped: cannot open"
                continue
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode):
                    yield rel, None, "skipped: not a regular file"
                    continue
                if st.st_size > MAX_FILE:
                    yield rel, None, "skipped: too big"
                    continue
                with os.fdopen(fd, "rb", closefd=False) as fh:
                    blob = fh.read(MAX_FILE + 1)
                if len(blob) > MAX_FILE:
                    yield rel, None, "skipped: grew too big while being read"
                else:
                    yield rel, blob, None
            finally:
                os.close(fd)
    for e in errors:
        yield str(getattr(e, "filename", "?")), None, "skipped: folder could not be read"
    for missed in sorted(expected - visited):      # e.g. swapped while we read: never visited = never GREEN
        yield os.path.relpath(missed, root).replace(os.sep, "/"), None, "skipped: folder changed or was never visited"


def _files_from_folder_paths(root: str):
    import stat
    errors = []
    expected, visited = set(), set()
    for dp, dns, fns in os.walk(root, followlinks=False, onerror=lambda e: errors.append(e)):
        visited.add(os.path.normpath(dp))
        dns[:] = [d for d in dns if d not in SKIP_DIRS]
        for d in list(dns):
            if os.path.islink(os.path.join(dp, d)):
                yield os.path.relpath(os.path.join(dp, d), root).replace(os.sep, "/"), None, "symlink (not followed)"
                dns.remove(d)
        expected.update(os.path.normpath(os.path.join(dp, d)) for d in dns)
        for fn in fns:
            full = os.path.join(dp, fn)
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            try:
                fd = os.open(full, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
            except OSError:
                yield rel, None, "symlink (not followed)" if os.path.islink(full) else "skipped: cannot open"
                continue
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode):
                    yield rel, None, "skipped: not a regular file"
                    continue
                if st.st_size > MAX_FILE:
                    yield rel, None, "skipped: too big"
                    continue
                with os.fdopen(fd, "rb", closefd=False) as fh:
                    blob = fh.read(MAX_FILE + 1)
                if len(blob) > MAX_FILE:
                    yield rel, None, "skipped: grew too big while being read"
                else:
                    yield rel, blob, None
            finally:
                os.close(fd)
    for e in errors:
        yield str(getattr(e, "filename", "?")), None, "skipped: folder could not be read"
    for missed in sorted(expected - visited):
        yield os.path.relpath(missed, root).replace(os.sep, "/"), None, "skipped: folder changed or was never visited"


LFS_POINTER = b"version https://git-lfs.github.com/spec/"
MAX_FINDINGS = 5000


def scan(source, allow: list | None = None, today: str | None = None) -> dict:
    import hashlib
    from datetime import date
    findings, skipped, n, read, hashes, gaps = [], [], 0, 0, {}, 0
    marks = {"read": [], "net": [], "cut": False}
    for path, data, note in source:
        n += 1
        if note:
            skipped.append(f"{safe(path)}: {note}")
            if not note.startswith("symlink"):    # decided by OUR note, never by the (attacker-chosen) file name
                gaps += 1
            continue
        if data.startswith(LFS_POINTER):             # a pointer, not the file: its real content was never seen
            skipped.append(f"{safe(path)}: git-lfs pointer (real content not fetched, not read)")
            gaps += 1
            continue
        read += 1
        hashes[path] = hashlib.sha256(data).hexdigest()
        check_file(path, data, findings, marks)
        if len(findings) > MAX_FINDINGS:
            skipped.append(f"stopped after {MAX_FINDINGS} findings: the rest was not checked")
            gaps += 1
            break
    extra, cut = cross_file(findings, marks)
    findings = findings + extra
    if cut:
        skipped.append(f"secret-file pairing stopped after {SECRET_MARK_MAX} lines: the rest was not paired")
        gaps += 1
    findings = apply_allow(findings, hashes, allow if allow is not None else load_allow(), today or date.today().isoformat())
    v = verdict(findings)
    if v != "RED" and (read == 0 or gaps):          # an unread file is never GREEN
        v = "INCOMPLETE"
    return {"files": n, "read": read, "skipped": skipped, "findings": findings, "verdict": v}


def main(argv: list[str]) -> int:
    show_text = "--show-text" in argv            # repo text is untrusted: off by default (agents read this output)
    argv = [a for a in argv if a != "--show-text"]
    if len(argv) != 1:
        print(__doc__)
        return 3
    target = argv[0]
    tmp = None
    if os.name == "posix":
        import signal
        signal.signal(signal.SIGALRM, lambda *a: (_ for _ in ()).throw(TimeoutError("whole job over time")))
        signal.alarm(JOB_SECONDS)
    try:
        if os.path.isdir(target):
            res = scan(files_from_folder(target))
            label = target
        else:
            bad = check_url(target)
            if bad:
                print(f"REFUSED: {bad}")
                return 3
            tmp = tempfile.mkdtemp(prefix="hg-check-")
            env = _clean_env(tmp)
            dest = os.path.join(tmp, "repo.git")
            subprocess.run(clone_cmd(target, dest), env=env, timeout=CLONE_TIMEOUT, check=True, cwd=tmp,
                           capture_output=True, preexec_fn=_limits if os.name == "posix" else None)
            res = scan(files_from_git(os.path.join(dest, ".git"), env))
            label = target
    except Exception as exc:
        why = ""
        if isinstance(exc, subprocess.CalledProcessError):
            why = ": " + git_reason(exc.stderr or b"", exc.returncode)
        elif isinstance(exc, subprocess.TimeoutExpired):
            why = ": git took too long (time limit reached)"
        elif isinstance(exc, subprocess.SubprocessError):
            why = ": git could not be started on this machine (process limits or permissions)"   # fixed wording; git's raw text can be attacker-chosen
        print(f"ERROR: could not check {safe(target)[:200]}: {type(exc).__name__}{why}")
        return 3
    finally:
        if tmp:
            shutil.rmtree(tmp, ignore_errors=True)
    order = {s: i for i, s in enumerate(reversed(SEV))}
    print(f"{res['verdict']}: {safe(label)}  ({MEANING[res['verdict']]})")
    print(f"  checked: {res['read']} of {res['files']} files read, nothing run; binary files are checked by type, not content")
    shown = [f for f in res["findings"] if not f.get("allowed")]
    known = len(res["findings"]) - len(shown)
    for f in sorted(shown, key=lambda f: (order[f["sev"]], f["file"], f["line"]))[:60]:
        line = f"  {f['sev'].upper():8} {f['rule']:22} {f['file'][:120]}:{f['line']}  {f['why']}"
        print(line + (f"  | {f['text']}" if show_text and f["text"] else ""))
    if not show_text and any(f["text"] for f in shown):
        print("  (repo text hidden: it is untrusted and may be aimed at an AI. A person can add --show-text.)")
    if known:
        print(f"  known-okay (allowlisted, content unchanged): {known}")
    if len(shown) > 60:
        print(f"  ... {len(shown) - 60} more")
    if res["skipped"]:
        print(f"  not read: {len(res['skipped'])} ({'; '.join(res['skipped'][:5])}{' ...' if len(res['skipped']) > 5 else ''})")
    print("  GREEN means no KNOWN trick was found, never a promise. RED = stop and have a person look.")
    return {"GREEN": 0, "YELLOW": 1, "RED": 2, "INCOMPLETE": 4}[res["verdict"]]


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
