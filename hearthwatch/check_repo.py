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

import ast
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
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
            ".php", ".pl", ".lua", ".java", ".kt", ".c", ".h", ".cpp", ".cs", ".swift", ".toml", ".cfg", ".ini",
            ".mts", ".cts", ".pyw"}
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


class _Full(Exception):
    pass


class _Capped(list):
    """A findings list with a hard size (Daybreak #9 + Codex review, Dec 22 2026). Past it the work STOPS (_Full),
    so one huge file cannot grow memory or keep running. Findings the allowlist already covers for THIS file are
    kept aside (allowed_rules is set per file from its sha256) and never fill the budget."""

    def __init__(self, limit: int):
        super().__init__()
        self.limit, self.overflow = limit, False
        self.allowed_rules, self.allowed_items, self.allowed_dropped = set(), [], 0

    def append(self, item):
        if item.get("rule") in self.allowed_rules:
            if len(self.allowed_items) < self.limit:
                self.allowed_items.append(item)
            else:
                self.allowed_dropped += 1
            return
        if len(self) >= self.limit:
            self.overflow = True
            raise _Full()
        super().append(item)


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


NPM_HOOKS = ("preinstall", "install", "postinstall", "prepublish", "preuninstall", "postuninstall", "prepare",
             "preprepare", "postprepare", "prepack", "postpack")
# A hook that downloads, decodes, or runs code given inline (any flag order: node -p, python3 -u -c, sh -c, bun -e).
# Words that make any hook critical wherever they appear (downloads, decoding, running code).
HOOK_DANGER_RE = re.compile(r"curl|wget|base64|eval|\bnc\b|child_process|subprocess|os\.system")
# How each interpreter reads its own short flags: letters that mean "code follows" (inline), and letters that take
# the rest of the bundle or the next word as their value (stop). Read like the interpreter's own option parser,
# so -uc, -cCODE, -pe, -lc, -ne, -eCODE are inline code while -Wonce, -mpkg, -r x are not (an outside review, Dec 7 2026).
#   (name, inline code, value: rest of the bundle or else the next word, attached-only value, ends option parsing,
#    long flags that ARE inline code, long flags whose value is the next word unless given with =)
# perl/ruby -0 and -l take only octal digits, so they are skipped digit by digit, never ending the bundle (an outside review).
_INTERP_FLAGS = (
    (re.compile(r"(?:python[0-9.]*|py|pypy[0-9.]*)"), "c", "WXQ", "", "m", ("--command",),
     ("--check-hash-based-pycs",)),
    (re.compile(r"(?:node|nodejs|bun|deno|tsx|ts-node)"), "ep", "rC", "", "", ("--eval", "--print"),
     ("--require", "--import", "--loader", "--experimental-loader", "--input-type", "--conditions", "--title",
      "--env-file", "--env-file-if-exists", "--inspect-port", "--max-old-space-size", "--stack-size", "--cwd",
      "--config", "--preload", "--tsconfig", "--project", "--compiler", "--log-level", "--watch-path")),
    (re.compile(r"(?:ba|z|da|k|a)?sh"), "c", "oO", "", "", (), ("--rcfile", "--init-file")),
    (re.compile(r"perl"), "eE", "IMm", "FiCdxDV", "", (), ()),
    (re.compile(r"ruby"), "e", "rICE", "xFTWKU", "", (), ("--encoding", "--external-encoding", "--internal-encoding",
                                                         "--enable", "--disable", "--dump")),
    (re.compile(r"php"), "rBRE", "cdftz", "", "", ("--run", "--process-begin", "--process-code", "--process-end"),
     ("--define", "--php-ini", "--file", "--zend-extension", "--rf", "--rc", "--re", "--rz", "--ri")),
)
_SHELL_RX = _INTERP_FLAGS[2][0]
_CMD_SEPS = (";", "&&", "||", "|", "&", "(", ")", "|&", "\n")
# words that run the next word as the command; the letters are their short flags that take a value
_WRAPPERS = {"env": "uSCa", "exec": "a", "command": "", "builtin": "", "time": "fo", "nice": "n", "nohup": "",
             "sudo": "ugCDhpUrt", "doas": "uC", "npx": "p", "bunx": "p", "pnpx": "p", "cross-env": "", "dotenv": "ec",
             "timeout": "sk", "xargs": "aEILnPsd", "stdbuf": "ioe", "ionice": "cnp", "setsid": "", "unbuffer": ""}
# their long flags that take the NEXT word as the value when written without "=" (an outside tester:
# `env --chdir /tmp node -e ...` must not read /tmp as the command)
_NPX_LONGS = ("--package", "--prefix", "--cache", "--registry", "--userconfig", "--workspace")
_WRAPPER_LONGS = {
    "env": ("--chdir", "--unset", "--split-string", "--argv0"),
    "time": ("--format", "--output"),
    "nice": ("--adjustment",),
    "sudo": ("--user", "--group", "--close-from", "--chdir", "--host", "--prompt", "--other-user", "--role",
             "--type", "--command-timeout", "--chroot"),
    "doas": ("--user",),
    "npx": _NPX_LONGS, "pnpx": _NPX_LONGS, "bunx": _NPX_LONGS,
    "timeout": ("--signal", "--kill-after"),
    "xargs": ("--arg-file", "--delimiter", "--max-args", "--max-procs", "--max-chars", "--process-slot-var"),
    "stdbuf": ("--input", "--output", "--error"),
    "ionice": ("--class", "--classdata", "--pid", "--pgid", "--uid"),
}
# long flags that never take a separate value (booleans, or optional values only after "=")
_NPX_BOOLS = ("--yes", "--no", "--no-install", "--quiet", "--silent", "--bun")
_WRAPPER_BOOLS = {
    "env": ("--ignore-environment", "--null", "--debug", "--default-signal", "--ignore-signal", "--block-signal",
            "--list-signal-handling"),
    "time": ("--portability", "--verbose", "--append", "--quiet"),
    "sudo": ("--non-interactive", "--preserve-env", "--login", "--shell", "--background", "--stdin", "--set-home",
             "--edit", "--reset-timestamp", "--remove-timestamp", "--validate", "--askpass", "--bell",
             "--preserve-groups"),
    "npx": _NPX_BOOLS, "pnpx": _NPX_BOOLS, "bunx": _NPX_BOOLS,
    "timeout": ("--foreground", "--preserve-status", "--verbose"),
    "xargs": ("--null", "--no-run-if-empty", "--verbose", "--interactive", "--open-tty", "--exit", "--eof",
              "--replace", "--max-lines", "--show-limits"),
    "setsid": ("--fork", "--wait", "--ctty"),
    "ionice": ("--ignore",),
}


def _is_command_word(word: str) -> bool:
    import posixpath
    name = posixpath.basename(word.strip("`$\"'(){}"))
    return name in _WRAPPERS or any(r[0].fullmatch(name) for r in _INTERP_FLAGS)


def _inline_code(cmd: str) -> bool:
    """True when the command runs code given inline to an interpreter: only the interpreter's own flags count,
    read like its own option parser until its script or first other argument, so `node build.js -e prod` or
    `tsc -p x` never does, while -uc, -cCODE, -pe, -lc, -ne and `perl -l -e` do."""
    import posixpath
    toks, _cut = _tokens(re.sub(r"[\r\n`]+", " ; ", cmd))  # a newline or a backtick starts a command (sh -c)
    pos, wrap, skip = True, None, False          # pos: the next word is a command (an outside review: `tsc --types node -p`)
    wname, pend = "", False                  # pend: an unknown wrapper long flag that may still take a value
    for k, t in enumerate(toks):
        if t in _CMD_SEPS or t in ("-exec", "-execdir", "-ok"):
            pos, wrap, pend, skip = True, None, False, False
            continue
        if skip:                                 # a flag's value, whatever it looks like (FOO=1, --, do, -u)
            skip = False
            continue
        if not pos:
            continue
        bare = t.strip("`$\"'(){}")
        if re.fullmatch(r"[A-Za-z_]\w*=.*", bare) or bare == "--":     # VAR=value before a command; dotenv --
            pend = False
            continue
        if t in ("if", "then", "elif", "else", "do", "while", "until", "!", "{"):   # the next word is a command
            pend = False
            continue
        if wrap is not None:                     # a wrapper's own flags and numbers (sudo -u bob, timeout 10)
            is_flag = bare.startswith("-") and len(bare) > 1
            if pend and not is_flag:             # an unknown long flag's value, unless this word is a command
                pend = False
                if not _is_command_word(bare):
                    continue
            if is_flag:
                pend = False
                if bare.startswith("--"):
                    flag = bare.split("=", 1)[0]
                    if "=" not in bare and flag in _WRAPPER_LONGS.get(wname, ()):
                        skip = True              # a known value flag: the next word is its value
                    elif "=" not in bare and flag not in _WRAPPER_BOOLS.get(wname, ()):
                        pend = True
                else:
                    skip = bare[-1] in wrap
                continue
            if re.fullmatch(r"[0-9.]+[smhd]?", bare):
                continue
        name = posixpath.basename(bare)
        if name in _WRAPPERS:
            wrap, wname, pend = _WRAPPERS[name], name, False
            continue
        wrap, pos = None, False                  # this word is the command; what follows are its arguments
        rule = next((r for r in _INTERP_FLAGS if r[0].fullmatch(name)), None)
        if not rule:
            continue
        _rx, inline, value, attached, ends, longs, long_value = rule
        shell = bool(_SHELL_RX.fullmatch(name))
        j = k + 1
        while j < len(toks):
            a = toks[j]
            if shell and a.startswith("+") and len(a) > 1:      # sh +e -c: +flags turn options off (an outside review)
                j += 2 if a[-1] in "oO" else 1
                continue
            if a in (";", "&&", "||", "|", "&", "(", ")") or a == "--" or not a.startswith("-") or a == "-":
                break
            if a.startswith("--"):
                if a.split("=", 1)[0] in longs:
                    return True
                j += 2 if (a in long_value and "=" not in a) else 1   # node --input-type module -e (an outside review)
                continue
            skip_next, end = False, False
            for n, ch in enumerate(a[1:], 1):
                if name in ("perl", "ruby") and ch in "0l1234567":
                    continue                         # -0 / -l take only octal digits: -le, -0e still reach e
                if ch in inline:
                    return True
                if ch in ends:
                    end = True
                    break
                if ch in attached:
                    break                            # its value is the rest of this word
                if ch in value:
                    skip_next = n == len(a) - 1      # nothing attached: the value is the next word
                    break
            if end:
                break
            j += 2 if skip_next else 1
    return False


def _hook_inline(cmd: str) -> bool:
    return bool(HOOK_DANGER_RE.search(cmd)) or _inline_code(cmd)
# prepare steps that are plain build or cleanup tools; a chain is low only when EVERY && step is one of these
_ARGS = r"(?:[ \t]+[\w@./=:*,-]+)*"
PREPARE_OK_RE = re.compile(r"(?:npx[ \t]+)?(?:husky(?:[ \t]+install)?|tsc|tsup|rollup|webpack|vite[ \t]+build|babel|"
                           r"node-gyp[ \t]+rebuild|rimraf|del|del-cli|shx[ \t]+rm|(?:npm|yarn|pnpm|bun)[ \t]+run[ \t]+[\w:.-]+)" + _ARGS)


def _plain_build(cmd: str) -> bool:
    """True when a prepare command is only known build/cleanup steps joined by &&: no newline ; | ` $( # > or
    inline code (npm hands the string to sh -c, so a newline is a second command)."""
    if re.search(r"[\r\n;|`#>]|\$\(", cmd) or _hook_inline(cmd):
        return False
    return all(PREPARE_OK_RE.fullmatch(part.strip()) for part in cmd.split("&&"))
# what makes a local build backend file install-time code: running commands, importing code, or the network
PY_EXEC_RE = re.compile(r"\bos\.(system|popen|exec\w*|spawn\w*|fork)\b|(?:^|[;:])[ \t]*from[ \t]+os[ \t]+import[ \t(][^\n#;:]*\b(system|popen|exec\w*|spawn\w*|fork\w*)\b|"
                        r"(?:^|[;:])[ \t]*import[ \t][^\n#;:]*\b(?:subprocess|pty|ctypes|importlib|urllib|requests|httpx|aiohttp|socket|ftplib|telnetlib)\b|"
                        r"\bfrom\s+(?:subprocess|pty|ctypes|importlib|urllib|requests|httpx|aiohttp|socket|ftplib|telnetlib)\b|"
                        r"\bbuiltins\.(?:exec|eval|compile|__import__)\b|__builtins__|"
                        r"\b(?:subprocess|pty|ctypes|importlib|urllib|requests|httpx|aiohttp|socket|ftplib|telnetlib)\.\w|"
                        r"__import__\s*\(|(?<![.\w])exec\s*\(|(?<![.\w])eval\s*\(|(?<![.\w])compile\s*\(|http\.client")
# what makes a script an install hook runs (or a file it imports) dangerous: running commands, evaluating code, the network
_JS_MODS = r"(?:node:)?(?:https?|http2|net|tls|dgram|dns|vm|child_process|worker_threads|axios|undici|node-fetch|got)"
JS_EXEC_RE = re.compile(r"\bchild_process\b|\bexecSync\b|\bexecFile(?:Sync)?\s*\(|\bspawn(?:Sync)?\s*\(|(?<![.\w])exec\s*\(|"
                        r"(?<![.\w])eval\s*\(|(?<![.\w])Function\s*\(|\bfetch\s*\(|\bhttps?\.(?:get|request)\s*\(|"
                        r"require\s*\(\s*['\"]" + _JS_MODS + r"['\"]|from\s+['\"]" + _JS_MODS + r"['\"]|"
                        r"import\s*\(\s*['\"]" + _JS_MODS + r"['\"]")
# a file's local imports: require('./x'), import ... from '../x', import('./x'), import './x'
LOCAL_IMPORT_RE = re.compile(r"(?:require\s*\(\s*|from\s+|import\s*\(\s*|import\s+)['\"](\.{1,2}/[^'\"\n]{1,200})['\"]")
# Python imports of the repo's own modules (an outside review, Dec 7 2026: an install script's sibling module was never read).
PY_FROM_RE = re.compile(r"^from\s+(\.{0,64})([A-Za-z_][\w.]{0,200})?\s+import\s+(.{1,400})$")
PY_IMPORT_RE = re.compile(r"^import\s+(.{1,400})$")
HOOK_INTERPRETERS = re.compile(r"^(?:node|nodejs|python[0-9.]*|py|tsx|ts-node|bun|deno|sh|bash|zsh|dash)$")
HOOK_VALUE_FLAGS = {"-r", "--require", "--import", "--loader", "--experimental-loader", "-m"}
HOOK_EXTS = ("", ".js", ".cjs", ".mjs", ".ts", ".mts", ".cts", ".jsx", ".tsx", ".py",
             "/index.js", "/index.cjs", "/index.mjs", "/index.ts", "/__main__.py", "/__init__.py")
HOOK_CHAIN_MAX = 50       # commands followed through npm/yarn/pnpm/bun run chains per package.json
HOOK_TARGET_MAX = 300     # referenced files followed per package.json
IMPORT_HOPS = 3           # local-import hops followed from a hook's script
HOOK_FOLLOW_BUDGET = 2_000_000   # candidate paths tried per scan, shared by every hook; more is a gap
IMPORTS_PER_FILE = 200       # local-import specs kept per file; more is a gap (a reached file over it is INCOMPLETE)


HOOK_RUNNERS = {"npm", "yarn", "pnpm", "bun", "npx"}
HOOK_TOKENS_MAX = 400
HOOK_CMD_MAX = 4000


def _tokens(cmd: str) -> tuple[list, bool]:
    """(tokens, truncated): a hook command split the way a shell would (quotes, ; && || | ( ) kept as tokens)."""
    import shlex
    cut = len(cmd) > HOOK_CMD_MAX
    try:
        lex = shlex.shlex(cmd[:HOOK_CMD_MAX], posix=True, punctuation_chars=True)
        lex.whitespace_split = True
        toks = list(lex)
    except ValueError:
        toks = cmd[:HOOK_CMD_MAX].split()
    if len(toks) > HOOK_TOKENS_MAX:
        cut, toks = True, toks[:HOOK_TOKENS_MAX]
    return toks, cut


def _runner_names(cmd: str, scripts: dict) -> list:
    """Script names a command may run through npm/yarn/pnpm/bun/npx: after a runner word, every token up to the
    next separator that is one of package.json's own scripts (flags like --silent in between don't hide it)."""
    toks, _cut = _tokens(cmd)
    names, live = [], False
    for t in toks:
        if t in (";", "&&", "||", "|", "&", "(", ")"):
            live = False
        elif t.strip("`$\"'") in HOOK_RUNNERS:
            live = True
        elif live and not t.startswith("-") and t not in ("run", "run-script", "install", "add", "ci", "i", "exec"):
            if isinstance(scripts.get(t), str):
                names.append(t)
    return names


def _hook_commands(scripts: dict, cmd: str) -> tuple[list, bool]:
    """([commands], truncated): the hook's command plus every script it reaches through npm/yarn/pnpm/bun run.
    truncated when the chain is longer than we follow."""
    scripts = scripts if isinstance(scripts, dict) else {}
    out, seen, todo, cut = [], set(), [(cmd, 0)], False
    while todo:
        c, depth = todo.pop(0)
        if len(out) >= HOOK_CHAIN_MAX:
            return out, True
        out.append(c)
        names = _runner_names(c, scripts)
        names += [p + n for n in list(names) for p in ("pre", "post") if isinstance(scripts.get(p + n), str)]
        for name in names:                       # npm run X also runs preX and postX (an outside review)
            if name in seen:
                continue
            if depth >= 4:
                cut = True                       # a further script exists that we did not follow
                continue
            seen.add(name)
            todo.append((scripts[name], depth + 1))
    return out, cut


def _hook_targets(cmd: str, root: str) -> tuple[list, bool]:
    """([(path, direct)], truncated): repo paths a hook command may run, resolved against the folder the command is
    in after any `cd` (a cd inside ( ) stays inside it). Every path-like token counts, plus the first argument after
    an interpreter (node, python, sh, tsx ...) and the values of -r/--require/--import/--loader/-m. direct = it came
    straight after an interpreter or loader flag (then even a .txt or .md file is what runs). Over-covering is safe:
    a candidate only matters when a repo file with that name runs commands."""
    import posixpath
    toks, cut = _tokens(cmd)
    base, stack, out, after_interp, want_value = root, [], [], False, None

    def at(rel):
        p = posixpath.normpath(posixpath.join(base, rel)) if base else posixpath.normpath(rel)
        return "" if p == "." else p

    k = 0
    while k < len(toks):
        t = toks[k]
        if t in ("(", "$("):
            stack.append(base)
            after_interp = False
            k += 1
            continue
        if t == ")":
            base = stack.pop() if stack else root
            after_interp = False
            k += 1
            continue
        t = t.strip("`$\"'{}")
        if t in ("", ";", "&&", "||", "|", "&", "<", ">", ">>", "2>"):
            after_interp = False
            k += 1
            continue
        if t == "cd" and k + 1 < len(toks):
            nb = at(toks[k + 1].strip("`$\"'{}"))
            base = root if (nb.startswith("..") or nb.startswith("/")) else nb
            k += 2
            continue
        if want_value:
            out.append((at(t), True))
            if want_value == "-m":
                out.append((at(t.replace(".", "/")), True))
            want_value = None
            if not HOOK_INTERPRETERS.match(posixpath.basename(t)):
                k += 1
                continue
        if t.startswith("-"):
            name, _, val = t.partition("=")
            if name in HOOK_VALUE_FLAGS:
                if val:
                    out.append((at(val), True))
                    if name == "-m":
                        out.append((at(val.replace(".", "/")), True))
                else:
                    want_value = name
            elif not t.startswith("--"):          # attached or bundled: -mevil, -um evil, -r./x (an outside tester)
                for n, ch in enumerate(t[1:], 1):    # only after letters that take no value (-Xcustom, -Cm are not -m)
                    if "-" + ch in HOOK_VALUE_FLAGS:
                        rest = t[n + 1:].lstrip("=")
                        if rest:
                            out.append((at(rest), True))
                            if ch == "m":
                                out.append((at(rest.replace(".", "/")), True))
                        else:
                            want_value = "-" + ch
                        break
                    if ch not in "bBdEhiIOPqsSuvVR":
                        break
            k += 1
            continue
        if HOOK_INTERPRETERS.match(posixpath.basename(t)):
            after_interp = True
        elif "://" not in t and len(t) <= 256 and ("/" in t or "." in t or after_interp):
            out.append((at(t), after_interp))
            after_interp = False
        k += 1
    out = [(p, d) for p, d in out if p]
    if len(out) > 100:
        cut, out = True, out[:100]
    return out, cut


# a download written to a file. Every gap is bounded and stops at ; | & so another command's flags never count
# (curl ... | grep -o x is not curl -o), and a hostile long line can't make the match slow.
_DLGAP = r"[^\n;|&]{0,400}?"
DL_TO_FILE = re.compile(r"\bcurl\b" + _DLGAP + r"(?:\s-[A-Za-z]*o\s*(?:=\s*)?|\s--output[\s=]+)(['\"]?)([^\s'\";|&<>()`]+)\1"
                        r"|\bwget\b" + _DLGAP + r"(?:\s-[A-Za-z]*O\s*(?:=\s*)?|\s--output-document[\s=]+)(['\"]?)([^\s'\";|&<>()`]+)\3"
                        r"|\b(?:curl|wget)\b" + _DLGAP + r"(?<![0-9>])>>?\s*(['\"]?)([^\s'\";|&<>()`]+)\5")
# a download that keeps the remote file name: wget URL (no -O), curl -O / --remote-name URL
DL_DEFAULT = re.compile(r"\bwget\b(?![^\n;|&]{0,400}?(?:\s-[A-Za-z]*O|\s--output-document))" + _DLGAP + r"\s['\"]?(https?://[^\s'\";|&<>()`]+)"
                        r"|\bcurl\b(?=[^\n;|&]{0,400}?(?:\s-[A-Za-z]*O[A-Za-z]*\b|\s--remote-name\b))" + _DLGAP + r"\s['\"]?(https?://[^\s'\";|&<>()`]+)")
RUN_WORDS = r"(?:sh|bash|zsh|dash|ksh|source|exec|python[0-9.]*|node|perl|ruby|pwsh|powershell)"
STAGED_WINDOW = 20        # logical lines after the download in which running the saved file counts
STAGED_LINE_MAX = 20_000  # characters of one logical line that are checked for staged downloads
STAGED_MATCH_MAX = 200    # saved-file names followed per file
SHELL_EXT = {".sh", ".bash", ".zsh", ".ksh", ".ps1", ".bat", ".cmd"}


def _logical_lines(lines: list) -> list:
    """Join shell continuations (a line ending in a backslash) so a command split over lines is read whole.
    A joined line stops growing at STAGED_LINE_MAX characters."""
    out, buf, start = [], "", 0
    for i, ln in enumerate(lines, 1):
        if not buf:
            start = i
        if ln.rstrip().endswith("\\") and len(buf) < STAGED_LINE_MAX:
            buf += ln.rstrip()[:-1] + " "
            continue
        out.append((start, buf + ln))
        buf = ""
    if buf:
        out.append((start, buf))
    return out


def _saved_names(ln: str):
    """File names a download on this line writes to (bounded count, bounded length)."""
    for m in DL_TO_FILE.finditer(ln):
        name = m.group(2) or m.group(4) or m.group(6) or ""
        if name and not name.startswith("-") and name != "/dev/null" and len(name) <= 256:
            yield m.end(), name
    for m in DL_DEFAULT.finditer(ln):
        url = (m.group(1) or m.group(2) or "").split("?", 1)[0].split("#", 1)[0].rstrip("/")
        name = url.rsplit("/", 1)[-1]
        if name and "://" not in name and len(name) <= 256:
            yield m.end(), name


def _staged_downloads(lines: list) -> tuple[list, bool]:
    """([(line, text)], truncated): a file downloaded on one line and run on a later one (an outside tester's
    staged downloader, Dec 7 2026). truncated = a line or the name budget was cut short."""
    logical = _logical_lines(lines)
    hits, truncated, followed = [], False, 0
    for k, (i, ln) in enumerate(logical):
        if len(ln) > STAGED_LINE_MAX:
            truncated, ln = True, ln[:STAGED_LINE_MAX]
        if "curl" not in ln and "wget" not in ln:
            continue
        for end, saved in _saved_names(ln):
            followed += 1
            if followed > STAGED_MATCH_MAX:
                return hits, True
            names = {re.escape(saved), re.escape(saved.rsplit("/", 1)[-1])}
            alt = "|".join(sorted(names, key=len, reverse=True))
            stop = r"(?=['\"\s;)&|<>`]|$)"
            run = re.compile(rf"(?:^|[;&|`(\s]){RUN_WORDS}\s+(?:-\S+\s+)*(?:<\s*)?['\"]?(?:\./)?(?:[^\s'\"]*/)?(?:{alt}){stop}"
                             rf"|(?:^|[;&|`(])\s*\.\s+['\"]?(?:\./)?(?:[^\s'\"]*/)?(?:{alt}){stop}"
                             rf"|(?:^|[;&|`(])\s*(?:sudo\s+(?:-\S+\s+)*)?['\"]?(?:\./|[^\s'\"]*/)(?:{alt}){stop}")
            for j, later in logical[k:k + STAGED_WINDOW]:
                body = (ln[end:] if j == i else later)[:STAGED_LINE_MAX]
                if run.search(body):
                    hits.append((i, ln))
                    break
            else:
                continue
            break
    return hits, truncated


def _dotted(node) -> str:
    """'Path.home', 'os.path.join', 'pathlib.Path' ... for a call's function; '' when it isn't a plain name chain."""
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return ""


PY_FOLD_MAX_BYTES = 3_000_000
PY_FOLD_MAX_NODES = 600_000
PY_FOLD_MAX_HELD = 8_000_000      # characters of folded text kept at once


_STACK_LOCK = threading.Lock()     # threading.stack_size is process-wide


def _parse_big_stack(text: str):
    """(tree, err): ast.parse in a worker thread with a bigger stack. Deeply nested hostile code can overflow the
    C stack inside Python's own parser and kill the whole process on some versions (Windows has a 1 MB default
    stack; found by CI Dec 7 2026); with room to recurse it ends in a RecursionError we catch. err: "" ok,
    "deep" (too deep, or the parser failed in a way we don't recognise: a gap, never a pass), or "syntax"."""
    box = {"tree": None, "err": "deep"}

    def run():
        try:
            box["tree"], box["err"] = ast.parse(text), ""
        except (SyntaxError, ValueError):
            box["err"] = "syntax"
        except BaseException:                       # RecursionError, MemoryError, anything unexpected: fail closed
            box["err"] = "deep"
    worker = None
    with _STACK_LOCK:                               # stack_size is process-wide: set, start, restore as one step
        old = threading.stack_size()
        try:
            for mb in (32, 16, 8, 0):
                try:
                    threading.stack_size(mb * 1024 * 1024)
                    worker = threading.Thread(target=run, daemon=True)
                    worker.start()
                    break
                except (ValueError, RuntimeError, OSError):
                    worker = None
        finally:
            threading.stack_size(old)
    if worker is None:
        return None, "deep"
    worker.join()
    return box["tree"], box["err"]


JS_FOLD_MAX_BYTES = 2_000_000
JS_FOLD_EXPR_MAX = 600          # longest expression folded; longer ones are not folded (never an error)
JS_FOLD_VALUE_MAX = 512         # longest folded value kept; a longer one is not folded
JS_FOLD_BINDINGS_MAX = 5000     # names remembered per file
JS_FOLD_DEPTH = 12              # nesting folded
JS_FOLD_ASSIGN_MAX = 100_000    # assignments followed per file
_JS_IDENT = re.compile(r"[A-Za-z_$][\w$]{0,80}")
# A file that touches the home folder in any spelling we can see: os.homedir, os.userInfo, the words HOME,
# USERPROFILE, HOMEPATH anywhere (process.env.HOME, { HOME } = process.env, comments too: over-covering is safe),
# or the env object used other than through a plain .NAME / ['NAME'] (process.env[k], e = process.env, ...env).
_JS_HOME_ANY = re.compile(r"homedir|userInfo|\bHOME\b|USERPROFILE|HOMEPATH|"
                          r"\bprocess\s*(?:\?\.|\.)\s*env\b(?!\s*(?:\?\.|\.)\s*[A-Za-z_$])"
                          r"(?!\s*\[\s*(['\"])[A-Za-z0-9_.-]{1,60}\1\s*\])|\bprocess\s*\[|"
                          r"\bprocess\b(?!\s*(?:\?\.|\.)\s*[A-Za-z_$])|\}\s*=\s*process\b|(?<![.\w$])env\s*(?:\?\.\s*)?\[|"
                          r"\bprocess\s*\.\s*env\s*(?:\?\.|\.)\s*[\w$]*\\|\bos\s*\[|require\s*\(\s*['\"`](?:node:)?os['\"`]|from\s+['\"](?:node:)?os['\"]|"
                          r"import\s*\(\s*['\"`](?:node:)?os|\b(?:globalThis|global|window|self)\s*\[|\bos\b(?!\s*(?:\?\.|\.)\s*[A-Za-z_$])(?=\s*[;,)\]}|?:])", re.M)
_JS_HOME_EXPR = re.compile(r"(?:(?:[A-Za-z_$][\w$]*|require\s*\(\s*['\"](?:node:)?os['\"]\s*\))\s*\.\s*)?homedir\s*\(\s*\)|"
                           r"(?:[A-Za-z_$][\w$]*\s*\.\s*)?userInfo\s*\(\s*\)\s*\.\s*homedir|"
                           r"process\s*\.\s*env\s*(?:\.\s*(?:HOME|USERPROFILE)|\[\s*(['\"])(?:HOME|USERPROFILE)\1\s*\])")
_JS_DIR_EXPR = re.compile(r"__dirname|__filename|process\s*\.\s*cwd\s*\(\s*\)|import\s*\.\s*meta\s*\.\s*(?:dirname|filename)")
# file reads, in any call form: fs.readFileSync(, fs['readFileSync'](, fs.readFileSync?.(, fs.promises.open(, Bun.file(
_JS_READ_RE = re.compile(r"\b(?:readFileSync|readFile|createReadStream|readSync|openSync|readJsonSync|readJson|"
                         r"readTextFileSync|readTextFile|readlinkSync|opendirSync|ReadStream|FileReadStream|"
                         r"copyFileSync|copyFile|cpSync|cp|linkSync|link|symlinkSync|symlink)\b\s*(?:['\"`]\s*\]\s*)?(?:\?\.\s*)?\(|"
                         r"\.\s*open\b\s*(?:\?\.\s*)?\(|\bBun\s*\.\s*file\s*\(|\bopenAsBlob\s*(?:\?\.\s*)?\(|"
                         r"(?<![\w$])(?:open|read)\s*(?:\?\.\s*)?\(|\]\s*(?:\?\.\s*)?\((?!\s*\))")
# NAME = / NAME += (not ==, =>, a.b =)
_JS_ASSIGN_RE = re.compile(r"(?<![\w$.])([A-Za-z_$][\w$]{0,80})[ \t]*(\*\*|<<|>>>|>>|\?\?|\|\||&&|[-+*/%&|^])?=(?![=>])")
_JS_JOINERS = {"path.join", "path.resolve", "path.posix.join", "path.posix.resolve", "path.normalize",
               "path.win32.join", "path.win32.resolve"}
_JS_ESC = {"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f", "v": "\v", "0": "\0", "\\": "\\", "'": "'",
           '"': '"', "`": "`", "/": "/", "$": "$", "\n": "", " ": "", " ": ""}
# a read function named but not called right there: aliased, destructured, .call()-ed, passed around
_JS_READ_NAMED = re.compile(r"\b(?:readFileSync|readFile|createReadStream|readSync|openSync|openAsBlob|open|"
                            r"readJsonSync|readJson|readTextFileSync|readTextFile|ReadStream|FileReadStream|"
                            r"copyFileSync|copyFile|cpSync|linkSync|symlinkSync)\b(?!\s*(?:\?\.\s*)?\()")
_JS_REGEX_BEFORE = set("(,=:[!&|?{};+-*%~^<>") | {""}
_JS_REGEX_WORDS = {"return", "typeof", "case", "do", "else", "in", "of", "new", "delete", "void", "throw", "yield",
                   "await", "instanceof"}


_JS_FS_LIT = re.compile(r"(['\"`])(?:node:)?fs(?:/promises)?\1")
_JS_FS_IDENT = re.compile(r"(?<![\w$])[A-Za-z_$][\w$]*(?![\w$])")
_JS_FS_STEP = re.compile(r"\s*(\?\.|\.)\s*([A-Za-z_$][\w$]*)")
_JS_PLAIN_NAME = r"[A-Za-z_$][\w$]*"
_JS_PLAIN_PATTERN = r"\{[\s\w$:,]*\}"                    # { a, b: c }: names only, no strings, keys, rest, defaults
_JS_LHS = r"(?:" + _JS_PLAIN_NAME + "|" + _JS_PLAIN_PATTERN + ")"
# const fs = require('fs'), or later in one declaration list of plain requires: const os = require('os'), fs = ...
_JS_REQ_BEFORE = re.compile(r"\b(?:const|let|var)\s+(?:" + _JS_LHS + r"\s*=\s*require\s*\(\s*['\"`][^'\"`\n\\]{1,80}['\"`]"
                            r"\s*\)(?:\s*\.\s*promises)?\s*,\s*)*(" + _JS_LHS + r")\s*=\s*require\s*\(\s*$")
_JS_REQ_AFTER = re.compile(r"\s*\)(\s*\.\s*promises\b)?[ \t]*(?:[;,}]|$|[\r\n]\s*(?:[A-Za-z_$}{'\";]|$))")
_JS_IMP_BEFORE = re.compile(r"(?:^|[;}\n\r])\s*import\s+(?:(" + _JS_PLAIN_NAME + r")\s*,\s*)?(?:(\*\s*as\s+"
                            + _JS_PLAIN_NAME + r")|(" + _JS_PLAIN_PATTERN + r")|(" + _JS_PLAIN_NAME
                            + r"))\s+from\s*$|(?:^|[;}\n\r])\s*import\s*$")
_JS_IMP_AFTER = re.compile(r"\s*(?:;|\n|\r|$|\b(?:with|assert)\b)")
_JS_FS_ODD_STEPS = {"valueOf", "constructor", "__proto__", "prototype", "bind", "call", "apply", "then", "default",
                    "__defineGetter__", "__lookupGetter__", "__lookupSetter__"}
_JS_MODULE_KEYS = {"promises", "default", "constants"}
FS_LITERALS_MAX = 200                                     # fs module mentions checked per file; more is a gap
_JS_SHORT_STR = re.compile(r"(['\"`])((?:(?!\1)[^\n\\]|\\(?:\r\n|[\s\S])){1,80})\1")
_JS_FS_SPEC = re.compile(r"(?:node:)?fs(?:/promises)?")
_JS_MODULE_CALLEE = re.compile(r"(?:\b(?:require|import|from|getBuiltinModule|_load|binding)\b|\()\s*\(?\s*$")
_JS_REGEX_BODY = re.compile(r"/( +)/")
_JS_FS_HINT = re.compile(r"\bfs\b|\brequire\b|\bimport\b|getBuiltinModule")


def _js_fs_unfollowable(code: str, bare: str, text: str = "") -> tuple:
    """(pos or None, gap): the first place where the fs module is used in a shape a text reader can't follow.
    An outside tester (Dec 8): `fn = fs[method]` beside an explicit homedir came back GREEN, and a review of a
    taint-tracking repair found a new spelling each round ((fs)[m], fs.valueOf()[m], escaped string keys, ...).
    So this is a whitelist, not a list of tricks: every mention of the module ('fs', 'node:fs', 'fs/promises' as a
    real string literal) must be `NAME = require('fs')` (optionally .promises), `{a, b: c} = require('fs')`, or a
    plain `import ... from 'fs'`; every later use of a name bound to the module must be `name.x...` (called or
    read), never computed, aliased, passed, spread, reassigned or turned back into the module (valueOf, bind,
    then, ...). Anything else is unfollowable: one note for the file, and the scan stops. Honest code almost always
    has these plain shapes. Linear: bounded look-back per mention, a set lookup per identifier."""
    bindings, decl = set(), set()
    mentions = 0
    u = re.search(r"\\u", bare)
    if u:
        return u.start(), False                           # f\u0073 or readFil\u0065Sync: a name spelled with an escape
    for s in _JS_SHORT_STR.finditer(code):
        body = s.group(2)
        if "\\" not in body or "${" in body or bare[s.start():s.start() + 1] != code[s.start():s.start() + 1]:
            continue
        v = _js_unescape(body)
        if v is None:
            if _JS_MODULE_CALLEE.search(code[max(0, s.start() - 40):s.start()]):
                return s.start(), False                   # an escape we can't decode where a module is named
        elif _JS_FS_SPEC.fullmatch(v):
            return s.start(), False                       # 'f\x73' / from 'f\x73': the fs module, escaped
    for m in _JS_FS_LIT.finditer(code):
        p = m.start()
        if bare[p:p + 1] != code[p:p + 1]:
            continue                                      # inside another string or a comment: not a mention
        mentions += 1
        if mentions > FS_LITERALS_MAX:
            return None, True
        before = code[max(0, p - 300):p]
        rb = _JS_REQ_BEFORE.search(before)
        ra = _JS_REQ_AFTER.match(code, m.end()) if rb else None
        if rb and ra:
            lhs = rb.group(1)
            off = p - len(before) + rb.start(1)
            if lhs.startswith("{"):
                for part in lhs[1:-1].split(","):
                    kv = [x.strip() for x in part.split(":")]
                    if len(kv) == 2 and kv[0] in _JS_MODULE_KEYS:
                        bindings.add(kv[1])
                    elif len(kv) == 1 and kv[0] in _JS_MODULE_KEYS:
                        bindings.add(kv[0])
            else:
                bindings.add(lhs)
            decl.update(range(off, off + len(lhs)))
            continue
        ib = _JS_IMP_BEFORE.search(before)
        if ib and _JS_IMP_AFTER.match(code, m.end()):
            off = p - len(before)
            for g in (1, 2, 4):
                if ib.group(g):
                    bindings.add(ib.group(g).split()[-1])
            if ib.group(3):
                for part in ib.group(3)[1:-1].split(","):
                    w = part.split()
                    if len(w) == 3 and w[1] == "as" and w[0] in _JS_MODULE_KEYS:
                        bindings.add(w[2])
                    elif len(w) == 1 and w[0] in _JS_MODULE_KEYS:
                        bindings.add(w[0])
            decl.update(range(off + ib.start(), p))
            continue
        return p, False                                   # the module named in any other shape
    if text:                                              # code our reader took for a regex literal
        for r in _JS_REGEX_BODY.finditer(code):
            raw = text[r.start(1):r.end(1)]
            if raw.strip() and (_JS_FS_HINT.search(raw) or any(x.group(0) in bindings for x in _JS_FS_IDENT.finditer(raw))):
                return r.start(), False
    if not bindings:
        return None, False
    for m in _JS_FS_IDENT.finditer(bare):                 # not inside strings or comments
        name, p = m.group(0), m.start()
        if name not in bindings or p in decl:
            continue
        k = p
        while k > 0 and code[k - 1] in " \t\r\n":
            k -= 1
        if k > 0 and code[k - 1] == "." and code[max(0, k - 3):k] != "...":
            continue                                      # obj.fs: a property, not the module
        j, steps, last = m.end(), 0, None
        while steps < 6:
            s = _JS_FS_STEP.match(code, j)
            if not s:
                break
            if s.group(2) in _JS_FS_ODD_STEPS:
                return p, False                           # fs.valueOf(), fs.bind(...): the module again
            last, j, steps = s.group(2), s.end(), steps + 1
        if steps == 0 or steps >= 6 or last in ("promises", "default"):
            return p, False                               # the module itself used as a value
        while j < len(code) and code[j] in " \t\r\n":
            j += 1
        if code.startswith("?.", j):
            j += 2
            while j < len(code) and code[j] in " \t\r\n":
                j += 1
        if code[j:j + 1] == "[":
            return p, False                               # fs.x[...], fs.x?. [...]
    return None, False


class _FoldBudget(Exception):
    pass


_JS_EOL = re.compile("[\n\r\u2028\u2029]")
_JS_EOL_CHARS = frozenset("\n\r\u2028\u2029")


def _js_line_end(s: str, i: int) -> int:
    """Index of the next JavaScript line terminator at or after i, or len(s). \r, U+2028 and U+2029 end a line
    (and so a // comment) just like \n: a reader that only knows \n can be shown code as a comment."""
    m = _JS_EOL.search(s, i)
    return m.start() if m else len(s)


def _js_skip_quote(s: str, i: int) -> int:
    """Index just past the string starting at s[i] (' " or `, a template's ${...} with nested strings and
    templates included), or len(s) when it never closes. A ' or " string stops at a newline. Linear."""
    n, modes, depth = len(s), [s[i]], [0]
    i += 1
    while i < n:
        c, m = s[i], modes[-1]
        if m == "$":                                 # code inside ${ }
            if s.startswith("//", i):
                i = _js_line_end(s, i)
                continue
            if s.startswith("/*", i):
                j = s.find("*/", i + 2)
                i = n if j < 0 else j + 2
                continue
            if c in "'\"`":
                modes.append(c)
                depth.append(0)
            elif c == "{":
                depth[-1] += 1
            elif c == "}":
                if depth[-1] == 0:
                    modes.pop()
                    depth.pop()
                else:
                    depth[-1] -= 1
            i += 1
            continue
        if c == "\\":
            i += 3 if s[i + 1:i + 3] == "\r\n" else 2   # a line continuation in a CRLF file is one escape
            continue
        if c == m or (c in "\n\r" and m != "`"):   # a ' or " string can't cross a line break
            modes.pop()
            depth.pop()
            i += 1
            if not modes:
                return i
            continue
        if m == "`" and c == "$" and s.startswith("${", i):
            modes.append("$")
            depth.append(0)
            i += 2
            continue
        i += 1
    return n


def _js_strip(text: str) -> tuple[str, str, bool]:
    """(code, bare): two copies of a JavaScript file with the same length and line breaks, in one linear pass.
    code has comments and regex literals blanked; bare also blanks the inside of strings (a template's ${...}
    stays code). A regex literal is only taken where a value can start (after ( , = : [ ! & | ? { } ; + - * % ~
    ^ < > or a word like return), so `a / b / c` stays division."""
    code, bare = list(text), list(text)
    n, i, prev, word, no_regex_until = len(text), 0, "", "", -1
    unclosed = False
    while i < n:
        c = text[i]
        if c == "/" and text.startswith("//", i):
            j = _js_line_end(text, i)
            code[i:j] = bare[i:j] = " " * (j - i)
            i = j
            continue
        if c == "/" and text.startswith("/*", i):
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
            for k in range(i, j):
                if text[k] != "\n":
                    code[k] = bare[k] = " "
            i = j
            continue
        if c == "/" and i > no_regex_until and (prev in _JS_REGEX_BEFORE or word in _JS_REGEX_WORDS):
            j, cls = i + 1, False
            while j < n and text[j] not in _JS_EOL_CHARS:
                if text[j] == "\\":
                    if j + 1 < n and text[j + 1] in _JS_EOL_CHARS:
                        break                        # a regex literal never crosses a line ending
                    j += 2
                    continue
                if text[j] == "[":
                    cls = True
                elif text[j] == "]":
                    cls = False
                elif text[j] == "/" and not cls:
                    break
                j += 1
            if j < n and text[j] == "/":             # a regex literal: blank its body in both copies
                code[i + 1:j] = bare[i + 1:j] = " " * (j - i - 1)
                i, prev, word = j + 1, "/", ""
                continue
            no_regex_until = j                       # no closing / on this line: don't rescan it (linear)
        if c in "'\"`":
            j = _js_skip_quote(text, i)
            if j >= n and (j - 1 <= i or text[n - 1] != c):
                unclosed = True                      # runs to the end of the file: the reading may be off from here
            if c == "`":                             # blank the template's text, keep its ${...} as code
                k, depth = i + 1, 0
                while k < j - 1:
                    if depth == 0 and text[k] == "\\":
                        bare[k] = " "
                        if k + 1 < j - 1 and text[k + 1] != "\n":
                            bare[k + 1] = " "
                        k += 2
                        continue
                    if depth == 0 and text.startswith("${", k):
                        depth, k = 1, k + 2
                        continue
                    if depth:
                        if text.startswith("//", k):
                            e = _js_line_end(text, k)
                            k = min(e, j - 1)
                            continue
                        if text.startswith("/*", k):
                            e = text.find("*/", k + 2)
                            k = j - 1 if e < 0 else min(e + 2, j - 1)
                            continue
                        if text[k] in "'\"`":
                            k = _js_skip_quote(text, k)
                            continue
                        depth += {"{": 1, "}": -1}.get(text[k], 0)
                    elif text[k] != "\n":
                        bare[k] = " "
                    k += 1
            else:
                for k in range(i + 1, max(i + 1, j - 1)):
                    if text[k] != "\n":
                        bare[k] = " "
            i, prev, word = j, c, ""
            continue
        if not c.isspace():
            if c.isalnum() or c in "_$":
                word = (word + c)[-12:] if (prev and (prev.isalnum() or prev in "_$")) else c
            else:
                word = ""
            prev = c
        i += 1
    return "".join(code), "".join(bare), unclosed


def _js_close(s: str, at: int) -> int:
    """Index of the bracket matching s[at], or -1. Linear, skips strings and templates."""
    want = {"(": ")", "[": "]", "{": "}"}[s[at]]
    depth, i = 0, at
    while i < len(s):
        c = s[i]
        if c in "'\"`":
            i = _js_skip_quote(s, i)
            continue
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
            if depth == 0:
                return i if c == want else -1
        i += 1
    return -1


def _js_split(s: str, sep: str) -> list:
    """Split at top-level `sep` ("+", ",", "||", "??"), outside strings, templates and brackets. Linear."""
    parts, depth, start, i = [], 0, 0, 0
    while i < len(s):
        c = s[i]
        if c in "'\"`":
            i = _js_skip_quote(s, i)
            continue
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        elif depth == 0 and s.startswith(sep, i):
            if sep == "+" and (s[i + 1:i + 2] in ("+", "=") or s[i - 1:i] == "+"):
                i += 1
                continue
            parts.append(s[start:i])
            start = i + len(sep)
            i += len(sep)
            continue
        i += 1
    parts.append(s[start:])
    return parts


def _js_unescape(body: str):
    """The text of a string body, or None for an escape we don't fold (legacy octal, a bad \\u or \\x)."""
    out, i = [], 0
    while i < len(body):
        c = body[i]
        if c != "\\":
            out.append(c)
            i += 1
            continue
        nx = body[i + 1:i + 2]
        if nx == "x":
            h = body[i + 2:i + 4]
            if not re.fullmatch(r"[0-9a-fA-F]{2}", h):
                return None
            out.append(chr(int(h, 16)))
            i += 4
        elif nx == "u":
            m = re.match(r"\{([0-9a-fA-F]{1,6})\}|([0-9a-fA-F]{4})", body[i + 2:i + 10])
            if not m:
                return None
            cp = int(m.group(1) or m.group(2), 16)
            if cp > 0x10FFFF:
                return None
            out.append(chr(cp))
            i += 2 + m.end()
        elif nx.isdigit() and (nx != "0" or body[i + 2:i + 3].isdigit()):
            return None                              # legacy octal: not folded
        elif nx == "\r":
            i += 3 if body[i + 2:i + 3] == "\n" else 2
        else:
            out.append(_JS_ESC.get(nx, nx))
            i += 2
    return "".join(out)


def _js_template(s: str, env: dict, budget: list, depth: int):
    """The text of a template string that is exactly s (`...${x}...`), or None."""
    if _js_skip_quote(s, 0) != len(s):
        return None
    out, i, lit = [], 1, 1
    while i < len(s) - 1:
        c = s[i]
        if c == "\\":
            i += 2
            continue
        if c == "$" and s[i + 1:i + 2] == "{":
            body = _js_unescape(s[lit:i])
            end = _js_close(s, i + 1)
            if body is None or end < 0:
                return None
            v = _js_eval(s[i + 2:end], env, budget, depth + 1)
            if v is None:
                return None
            out += [body, v]
            i = lit = end + 1
            continue
        i += 1
    body = _js_unescape(s[lit:-1])
    if body is None:
        return None
    v = "".join(out) + body
    return v if len(v) <= JS_FOLD_VALUE_MAX else None


def _js_eval(expr: str, env: dict, budget: list, depth: int = 0):
    """The string an expression surely builds, or None. Handles string literals, + , a || b / a ?? b when every
    side folds to the same value, template strings, known names, the home folder (as "~"), __dirname /
    process.cwd() (as "."), path.join/resolve, [..].join(sep), process.env[<key>] and String.fromCharCode.
    Nothing is run. Every call spends its length from the file's budget; a value is never cut short."""
    s = expr.strip()
    if not s or len(s) > JS_FOLD_EXPR_MAX or depth > JS_FOLD_DEPTH:
        return None
    budget[0] -= len(s)
    if budget[0] < 0:
        raise _FoldBudget()
    if s[0] == "(" and _js_close(s, 0) == len(s) - 1:
        return _js_eval(s[1:-1], env, budget, depth + 1)
    for op in ("||", "??"):
        alts = _js_split(s, op)
        if len(alts) > 1:
            vals = {_js_eval(a, env, budget, depth + 1) for a in alts}
            return vals.pop() if len(vals) == 1 and None not in vals else None
    plus = _js_split(s, "+")
    if len(plus) > 1:
        out = []
        for p in plus:
            v = _js_eval(p, env, budget, depth + 1)
            if v is None:
                return None
            out.append(v)
        v = "".join(out)
        return v if len(v) <= JS_FOLD_VALUE_MAX else None
    if s[0] in "'\"":
        if _js_skip_quote(s, 0) != len(s) or s[-1] != s[0]:
            return None
        v = _js_unescape(s[1:-1])
        return v if v is not None and len(v) <= JS_FOLD_VALUE_MAX else None
    if s[0] == "`":
        return _js_template(s, env, budget, depth)
    sh = env.get("\0shadow", ())
    if _JS_HOME_EXPR.fullmatch(s):
        return None if sh and re.search(r"\b(?:" + "|".join(sh) + r")\b", s) else "~"
    if _JS_DIR_EXPR.fullmatch(s):
        return None if "process" in sh and "process" in s else "."
    if _JS_IDENT.fullmatch(s):
        return env.get(s)
    m = re.match(r"process\s*\.\s*env\s*\[", s)
    if m and "process" in sh:
        return None
    if m and _js_close(s, m.end() - 1) == len(s) - 1:
        key = _js_eval(s[m.end():-1], env, budget, depth + 1)
        return "~" if key in ("HOME", "USERPROFILE") else None
    m = re.match(r"String\s*\.\s*fromCharCode\s*\(", s)
    if m and "String" in sh:
        return None
    if m and _js_close(s, m.end() - 1) == len(s) - 1:
        nums = s[m.end():-1].split(",")
        if all(re.fullmatch(r"\s*(?:0|[1-9]\d{0,6})\s*", x) for x in nums if x.strip()):
            try:
                v = "".join(chr(int(x) & 0xFFFF) for x in nums if x.strip())   # JavaScript keeps the low 16 bits
            except (ValueError, OverflowError):
                return None
            return v if len(v) <= JS_FOLD_VALUE_MAX else None
        return None
    m = re.match(r"([A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*){0,3})\s*\(", s)
    if m and _js_close(s, m.end() - 1) == len(s) - 1:
        if re.sub(r"\s+", "", m.group(1)) not in _JS_JOINERS or "path" in sh:
            return None
        vals = []
        for a in _js_split(s[m.end():-1], ","):
            if not a.strip():
                continue
            v = _js_eval(a, env, budget, depth + 1)
            if v is None:
                return None
            vals.append(v)
        v = "/".join(x for x in vals if x != "") or "."
        return v if len(v) <= JS_FOLD_VALUE_MAX else None
    if s[0] == "[":
        end = _js_close(s, 0)
        m = re.match(r"\s*\.\s*join\s*\(", s[end + 1:]) if end > 0 else None
        if m and _js_close(s, end + m.end()) == len(s) - 1:
            arg = s[end + 1 + m.end():-1]
            sep = _js_eval(arg, env, budget, depth + 1) if arg.strip() else ","
            if "Array" in sh:
                return None
            vals, items = [], _js_split(s[1:end], ",")
            if items and not items[-1].strip():
                items = items[:-1]                   # [a, b,] : one trailing comma
            for a in items:
                if not a.strip():
                    return None                      # a hole ([a, , b]) joins as "" in JavaScript: not folded
                v = _js_eval(a, env, budget, depth + 1)
                if v is None:
                    return None
                vals.append(v)
            if sep is None:
                return None
            v = sep.join(vals)
            return v if len(v) <= JS_FOLD_VALUE_MAX else None
    return None


_JS_SHADOWABLE = ("path", "os", "homedir", "userInfo", "String", "process", "Array")
_JS_SAFE_BIND = re.compile(r"\s*(?:require\s*\(\s*['\"](?:node:)?(?:path|os)['\"]\s*\)|await\s+import\s*\(\s*['\"](?:node:)?(?:path|os)['\"]\s*\))\s*[;,\n]")


def _js_shadowed(text: str) -> set:
    """Which of path, os, homedir, userInfo, String, process could mean something else here: the name appears
    anywhere but as `NAME.` (a property read) or on a plain require/import of the real module. Coarse on purpose:
    parameters, destructuring of any shape and imports all count. A changed method (path.join = ..., anything
    .prototype, String.fromCharCode = ...) marks them all. Over-covering only turns a known path into a note."""
    if re.search(r"\.\s*(?:join|resolve|normalize|fromCharCode|homedir|userInfo|env|posix|win32)\s*(?:&&|\|\||\?\?)?=(?![=>])|\bprototype\b|"
                 r"\bdefinePropert(?:y|ies)\b|\bsetPrototypeOf\b|\bgetPrototypeOf\b|__proto__|\bObject\s*\.\s*assign\b|\bReflect\b|"
                 r"\[\s*['\"`](?:join|resolve|normalize|fromCharCode|homedir|userInfo|env|posix|win32)['\"`]\s*\]\s*(?:&&|\|\||\?\?)?=(?![=>])", text):
        return set(_JS_SHADOWABLE)
    safe_lines = {m.start() for m in re.finditer(
        r"(?m)^[ \t]*(?:(?:const|let|var)\s+(?:[A-Za-z_$][\w$]*|\{[A-Za-z0-9_$, \t]{0,200}\})\s*=\s*require\s*\(\s*['\"](?:node:)?(?:path|os)['\"]\s*\)"
        r"|import\s+(?:[A-Za-z_$][\w$]*|\*\s+as\s+[A-Za-z_$][\w$]*|\{[A-Za-z0-9_$, \t]{0,200}\})\s+from\s+['\"](?:node:)?(?:path|os)['\"])"
        r"[ \t]*;?[ \t]*(?://[^\n]*)?\r?$", text)}
    line_starts = [0] + [m.end() for m in re.finditer("\n", text)]
    import bisect
    out = set()
    for name in _JS_SHADOWABLE:
        for m in re.finditer(r"(?<![\w$])" + re.escape(name) + r"(?![\w$])", text):
            if text[m.start() - 1:m.start()] == "." and text[max(0, m.start() - 3):m.start()] != "...":
                continue                             # a.path: someone else's property (but ...path is a binding)
            if re.match(r"\s*(?:\?\.|\.)\s*[A-Za-z_$]", text[m.end():m.end() + 40]):
                continue                             # NAME.prop: a read, not a binding
            if line_starts[bisect.bisect_right(line_starts, m.start()) - 1] in safe_lines:
                continue                             # const path = require('path') / import os from 'os'
            out.add(name)
            break
    return out


def _js_is_secret(v: str) -> bool:
    import posixpath
    raw = v.replace("\\", "/")
    return bool(STRONG_SECRET_RE.search(raw) or STRONG_SECRET_RE.search(posixpath.normpath(raw)))


def _js_first_arg(code: str, at: int, budget: list) -> str | None:
    """The first argument of the call whose ( is code[at]: up to the first top-level , or the closing ).
    None when longer than JS_FOLD_EXPR_MAX (a long callback after it never matters). Spends from the budget."""
    if code[at:at + 1] != "(":
        return None
    depth, i, n = 0, at + 1, len(code)
    while i < n and i - at <= JS_FOLD_EXPR_MAX + 1:
        c = code[i]
        if c in "'\"`":
            i = _js_skip_quote(code, i)
            continue
        if c in "([{":
            depth += 1
        elif c in ")]}":
            if depth == 0:
                break
            depth -= 1
        elif c == "," and depth == 0:
            break
        i += 1
    budget[0] -= i - at
    if budget[0] < 0:
        raise _FoldBudget()
    if i >= n or i - at > JS_FOLD_EXPR_MAX + 1:
        return None
    return code[at + 1:i] if code[at + 1:i].strip() else None


def _js_rhs(code: str, at: int, budget: list) -> str | None:
    """The right-hand side starting at code[at]: up to a top-level ; , or a newline that ends the expression
    (one that is not finished, or whose next line starts with an operator, goes on). None when longer than
    JS_FOLD_EXPR_MAX or empty. Spends from the budget."""
    depth, i, n, out = 0, at, len(code), None
    while i < n and i - at <= JS_FOLD_EXPR_MAX:
        c = code[i]
        if c in "'\"`":
            i = _js_skip_quote(code, i)
            continue
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
            if depth < 0:
                out = code[at:i]
                break
        elif depth == 0 and c in ";,":
            out = code[at:i]
            break
        elif depth == 0 and c == "\n":
            before = code[at:i].rstrip()
            j = i
            while j < n and j - at <= JS_FOLD_EXPR_MAX and code[j] in " \t\r\n":
                j += 1
            if j < n and j - at > JS_FOLD_EXPR_MAX:
                out = None                           # too much blank space to see whether it goes on: unknown
                break
            if not before or before[-1] in "+-*/%&|^?:=,.([{<>!~" or (j < n and code[j] in "+-*/%&|^?:.[=<>"):
                i = j                                # the expression goes on: a +\n b, a\n  .concat(b)
                continue
            out = code[at:i]
            break
        i += 1
    else:
        out = code[at:i] if i >= n else None
    budget[0] -= i - at
    if budget[0] < 0:
        raise _FoldBudget()
    return out if out is not None and out.strip() and len(out) <= JS_FOLD_EXPR_MAX else None


def _js_secret_paths(text: str) -> tuple[list, list, str]:
    """([(line, path)], [(line, text)], gap) for a JavaScript/TypeScript file, read as text (nothing is run).
    RED side, best effort: secret-file paths it builds from pieces (an outside tester: `~/.aws/credentials`
    from fragments, read, handed to a helper in another file that sends it). Safety net, coarse on purpose:
    when the file touches the home folder in any spelling, every file read whose path we can't fold to a known
    value is returned, so the caller never leaves it GREEN. Anything that confuses the reading (a fake
    assignment in a string, a regex, a long expression) only makes a value unknown, never a wrong known one.
    Linear: one strip pass, and the folding spends from a budget of a few times the file's size."""
    import bisect
    home = bool(_JS_HOME_ANY.search(text))
    if len(text) > JS_FOLD_MAX_BYTES:
        return [], [], ("too large for secret-path folding" if home else "")
    nl = [i for i, c in enumerate(text) if c == "\n"]

    def line_of(pos):
        return bisect.bisect_right(nl, pos) + 1

    capped = assign_cut = False
    code, bare, unclosed = _js_strip(text)
    home = home or bool(_JS_HOME_ANY.search(code)) or bool(re.search(r"\\[ux]", bare))   # an escape in code itself
    shadow = _js_shadowed(code) | _js_shadowed(text)
    events = []
    for m in _JS_ASSIGN_RE.finditer(text):
        if len(events) >= JS_FOLD_ASSIGN_MAX:
            assign_cut = True                        # later assignments are never evaluated: like running out of budget
            break
        events.append((m.start(), "a", m))
    rpos = {m.end() - 1 for m in _JS_READ_RE.finditer(text)} | {m.end() - 1 for m in _JS_READ_RE.finditer(code)}
    events += [(p, "r", None) for p in rpos]
    events.sort(key=lambda e: e[0])
    env, built, unresolved, seen_built = {"\0shadow": tuple(sorted(shadow))}, [], [], set()
    bare_env = {"\0shadow": tuple(sorted(shadow))}
    reads = sum(1 for e in events if e[1] == "r")
    budget = [3 * len(text) + 200_000]
    try:
        for pos, kind, m in events:
            if kind == "a":
                name, op = m.group(1), m.group(2)
                real = bare[m.start():m.end()] == text[m.start():m.end()]   # not inside a string or comment
                if not real and code[m.start():m.end()] != text[m.start():m.end()]:
                    continue                         # inside a comment: not code at all
                rhs = _js_rhs(code, m.end(), budget) if real else None
                v = _js_eval(rhs, env, budget) if rhs is not None else None
                if op == "+" and v is not None:
                    v = env[name] + v if name in env else None
                    if v is not None and len(v) > JS_FOLD_VALUE_MAX:
                        v = None
                elif op:
                    v = None
                if v is None:
                    env.pop(name, None)              # unknown from here on (a string that looks like p = '...' too)
                    continue
                if name in env or len(env) < JS_FOLD_BINDINGS_MAX:
                    env[name] = v
                else:
                    capped = True
                if _js_is_secret(v):
                    ln = line_of(pos)
                    if ln not in seen_built:
                        seen_built.add(ln)
                        built.append((ln, v))
                continue
            src = code if code[pos:pos + 1] == "(" else text   # a read our stripping hid is still judged
            quoted = bare[pos:pos + 1] != text[pos:pos + 1]     # inside a string, comment or regex literal
            first = _js_first_arg(src, pos, budget)
            v = _js_eval(first, env, budget) if first is not None else None
            # the net judges the path WITHOUT names: a name can be shadowed, destructured or reassigned in ways a
            # text reader can't follow, so only a path built from literals alone counts as known
            v0 = _js_eval(first, dict(bare_env), budget) if first is not None else None
            ln = line_of(pos)
            hit = next((x for x in (v, v0) if x is not None and _js_is_secret(x)), None)
            if quoted:
                # an example in a string or comment (an outside tester, Dec 8: a quoted read + an unrelated fetch
                # came back RED) is not a known read; our own stripping can be fooled, so it stays a note, not silence
                if hit is not None or (home and v0 is None):
                    unresolved.append((ln, text[max(0, pos - 60):pos + 80].replace("\n", " ").strip()[:140]))
            elif hit is not None:
                if ln not in seen_built:
                    seen_built.add(ln)
                    built.append((ln, hit))
            elif v0 is None and home:
                unresolved.append((ln, text[max(0, pos - 60):pos + 80].replace("\n", " ").strip()[:140]))
    except _FoldBudget:
        budget_gap = True
    else:
        budget_gap = False
    if home:                                         # the file-system module itself used in a way we can't follow
        fs_pos, fs_gap = _js_fs_unfollowable(code, bare, text)
        budget_gap = budget_gap or fs_gap or unclosed
        if fs_pos is not None:
            unresolved.append((line_of(fs_pos), "fs module used in a shape we can't follow: "
                               + text[max(0, fs_pos - 40):fs_pos + 80].replace("\n", " ").strip()[:110]))
    if home:                                         # a read function aliased or passed around: not judged, so a note
        named = 0
        for m in _JS_READ_NAMED.finditer(text):
            if re.match(r"\s*(?:['\"`]\s*\]\s*)?(?:\?\.\s*)?\(", text[m.end():m.end() + 8]):
                continue
            named += 1
            if named > SECRET_MARK_MAX:
                budget_gap = True
                break
            if True:
                unresolved.append((line_of(m.start()), text[max(0, m.start() - 60):m.end() + 60]
                                   .replace("\n", " ").strip()[:140]))
    if budget_gap or assign_cut:
        return built, unresolved, ("too much to fold for secret paths; not every file read was judged" if home else "")
    gap = "too many names to follow; not every file read was judged" if capped and home and reads else ""
    return built, unresolved, gap


_PY_RISKY_MODS = {"os", "posix", "nt", "subprocess", "commands", "popen2", "pty", "socket", "builtins", "__builtin__",
                  "ctypes", "importlib", "urllib", "urllib2", "requests", "httplib", "http"}
_PY_ALIAS_CALLS = re.compile(r"system|popen\w*|exec\w*|spawn\w*|fork\w*|call|run|Popen|check_output|check_call|"
                             r"getoutput|getstatusoutput|connect|create_connection|urlopen|urlretrieve|get|post|put|"
                             r"request|Request|HTTPConnection|HTTPSConnection|import_module|__import__|eval|compile|"
                             r"CDLL|cdll")
_PY_IMPORT_STMT = re.compile(r"(?:^|[;:])[ \t]*import[ \t]+([^\n;#]+)", re.M)
_PY_FROM_STMT = re.compile(r"(?:^|[;:])[ \t]*from[ \t]+([\w.]+)[ \t]+import[ \t]+\(?([^\n;#)]+)", re.M)
_PY2_EXEC_STMT = r"(?:^|[;:])[ \t]*exec[ \t]+[\"'(\w]"


_LINE_BREAKS = frozenset("\n\r\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029")


def _py_mask(text: str) -> str:
    """The same text with the inside of every Python string literal and every # comment blanked (quotes, line
    breaks and length kept, so .splitlines() lines up). For the Python 2 alias rule only: an outside tester
    (Dec 8) showed `print "example: o.system('id')"` turning RED. One linear pass; any prefix (r, b, u, f),
    single or triple quotes; a backslash always skips the next character (true for raw strings' quotes too)."""
    out, n, i = list(text), len(text), 0
    while i < n:
        c = text[i]
        if c == "#":
            while i < n and text[i] not in _LINE_BREAKS:
                out[i] = " "
                i += 1
            continue
        if c in "'\"":
            q = text[i:i + 3] if text[i:i + 3] in ("'''", '\"\"\"') else c
            j = i + len(q)
            while j < n:
                if text[j] == "\\":
                    j += 3 if text[j + 1:j + 3] == "\r\n" else 2   # a line continuation in a CRLF file too
                    continue
                if text.startswith(q, j):
                    break
                if len(q) == 1 and text[j] in _LINE_BREAKS:
                    break                            # an unclosed one-line string ends at the line break
                j += 1
            for k in range(i + len(q), min(j, n)):
                if text[k] not in _LINE_BREAKS:
                    out[k] = " "
            i = min(n, j + len(q))
            continue
        i += 1
    return "".join(out)


def _py_alias_rx(text: str):
    """For a Python file the parser can't read (an outside tester: a Python 2 setup.py with `import os as o;
    o.system(...)`): a rule matching a risky module used through any alias (several per line, after ; too), a
    risky function imported under another name, and the Python 2 `exec "..."` statement. Text only."""
    body = text[:PY_FOLD_MAX_BYTES]
    mods, funcs = set(), set()
    for m in list(_PY_IMPORT_STMT.finditer(body))[:2000]:
        for clause in m.group(1).split(","):
            parts = clause.split()
            if len(parts) == 3 and parts[1] == "as" and parts[0].split(".")[0] in _PY_RISKY_MODS:
                mods.add(parts[2])
    for m in list(_PY_FROM_STMT.finditer(body))[:2000]:
        if m.group(1).split(".")[0] not in _PY_RISKY_MODS:
            continue
        for clause in m.group(2).split(","):
            parts = clause.split()
            if parts and _PY_ALIAS_CALLS.fullmatch(parts[0]):
                funcs.add(parts[2] if len(parts) == 3 and parts[1] == "as" else parts[0])
            elif len(parts) == 3 and parts[1] == "as" and parts[0] in ("request", "client", "subprocess", "util"):
                mods.add(parts[2])                   # from urllib import request as r; never environ, path, ...
    mods = set(sorted(x for x in mods if re.fullmatch(r"[A-Za-z_]\w{0,60}", x) and x != "_")[:200])
    funcs = set(sorted(x for x in funcs if re.fullmatch(r"[A-Za-z_]\w{0,60}", x) and x != "_")[:200])
    parts = [_PY2_EXEC_STMT]
    if mods:
        parts.append(r"(?<![\w.])(?:" + "|".join(sorted(re.escape(n) for n in mods)) + r")\s*\.\s*(?:\w+\s*\.\s*)?(?:"
                     + _PY_ALIAS_CALLS.pattern + r")\s*\(")
    if funcs:
        parts.append(r"(?<![\w.])(?:" + "|".join(sorted(re.escape(n) for n in funcs)) + r")\s*\(")
    return re.compile("|".join(parts), re.M)


def _py_secret_paths(text: str) -> tuple[list, str]:
    """([(line, path)], gap) for secret-file paths a Python file spells out or builds from pieces: string constants
    (implicit concatenation and escapes included), +, f-strings, Path.home(), the / operator, os.path.join,
    expanduser, joinpath, str.join and simple variables. Read with ast only: nothing is imported or run.
    One iterative post-order walk in source order (children before parents, an assignment after its value, no
    recursion on any Python version); every node is folded once from its children's stored values, so work is
    linear. gap is a reason when the file was too big to fold, '' otherwise."""
    if len(text) > PY_FOLD_MAX_BYTES:
        return [], "too large for secret-path folding"
    tree, err = _parse_cached(text)
    if err == "deep":
        return [], "nested too deeply for secret-path folding"
    if tree is None:
        return [], ""                                   # not Python 3 text: the line rules still apply
    env, memo, held = {}, {}, [0]                     # held = characters kept in env + memo (bounded)
    home_calls = {"Path.home", "pathlib.Path.home", "PurePath.home", "PosixPath.home"}
    path_ctors = {"Path", "pathlib.Path", "PurePath", "PosixPath", "PurePosixPath", "str", "os.fspath"}

    def val(n):
        v = memo.get(id(n)) if n is not None else None
        return v if isinstance(v, str) else None

    def fold(n):
        if isinstance(n, ast.Constant):
            return n.value[:4096] if isinstance(n.value, str) else None
        if isinstance(n, ast.Name):
            return env.get(n.id) if isinstance(n.ctx, ast.Load) else None
        if isinstance(n, ast.FormattedValue):
            return val(n.value)
        if isinstance(n, ast.JoinedStr):
            parts = [val(v) for v in n.values]
            return None if None in parts else "".join(parts)[:4096]
        if isinstance(n, ast.BinOp):
            a, b = val(n.left), val(n.right)
            if a is None or b is None:
                return None
            if isinstance(n.op, ast.Add):
                return (a + b)[:4096]
            if isinstance(n.op, ast.Div):
                return (a.rstrip("/") + "/" + b.lstrip("/"))[:4096]
            return None
        if isinstance(n, ast.Attribute):
            return val(n.value)                          # x.expanduser() etc. read x's value through the attribute
        if isinstance(n, (ast.List, ast.Tuple)):
            parts = [val(e) for e in n.elts[:25]]
            return tuple(parts) if len(n.elts) <= 24 and None not in parts else None
        if isinstance(n, ast.Subscript) and _dotted(n.value) == "os.environ":
            return "~" if val(n.slice) == "HOME" else None
        if isinstance(n, ast.Call):
            name = _dotted(n.func)
            args = [val(a) for a in n.args[:12]]
            if name in home_calls or (isinstance(n.func, ast.Attribute) and n.func.attr == "home" and not n.args):
                return "~"
            if name in ("os.getenv", "getenv", "os.environ.get"):
                return "~" if args[:1] == ["HOME"] else None
            if name in ("os.path.expanduser", "expanduser", "os.path.abspath", "os.path.normpath", "os.path.realpath"):
                return args[0] if args else None
            if name in ("os.path.join", "posixpath.join", "path.join") or name in path_ctors:
                if not args or None in args:
                    return None
                return "/".join(a.strip("/") if k else a.rstrip("/") for k, a in enumerate(args))[:4096]
            if isinstance(n.func, ast.Attribute):
                attr = n.func.attr
                if attr in ("expanduser", "resolve", "absolute", "as_posix"):
                    return val(n.func)
                if attr == "joinpath":
                    base = val(n.func)
                    if base is None or None in args:
                        return None
                    return "/".join([base.rstrip("/")] + [a.strip("/") for a in args])[:4096]
                if attr == "join" and isinstance(n.func.value, ast.Constant) and isinstance(n.func.value.value, str) \
                        and len(n.args) == 1:
                    parts = memo.get(id(n.args[0]))
                    return n.func.value.value.join(parts)[:4096] if isinstance(parts, tuple) else None
        return None

    def env_set(name, v):
        old = env.pop(name, None)
        held[0] -= len(old) if old else 0
        if v is not None:
            env[name] = v
            held[0] += len(v)

    def assign(n):
        if isinstance(n, ast.AnnAssign) and n.value is None:
            return                                       # "d: str" alone doesn't change d
        v = val(getattr(n, "value", None))
        if isinstance(n, ast.AugAssign):
            if isinstance(n.target, ast.Name):
                cur = env.get(n.target.id)
                env_set(n.target.id, (cur + v)[:4096] if isinstance(n.op, ast.Add) and v is not None and cur is not None else None)
            return
        for t in (n.targets if isinstance(n, ast.Assign) else [n.target]):
            if isinstance(t, ast.Name):
                env_set(t.id, v)

    hits, seen, count = [], set(), 0
    stack = [(tree, False)]

    def size(v):
        return len(v) if isinstance(v, str) else sum(len(x) for x in v) if isinstance(v, tuple) else 0

    try:
        while stack:
            n, done = stack.pop()
            if not done:
                count += 1
                if count > PY_FOLD_MAX_NODES:
                    return [], "too many nodes for secret-path folding"
                stack.append((n, True))
                stack.extend((c, False) for c in reversed(list(ast.iter_child_nodes(n))))
                continue
            if isinstance(n, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
                assign(n)
                if held[0] > PY_FOLD_MAX_HELD:
                    return [], "too much text held for secret-path folding"
            elif isinstance(n, ast.expr):
                s = fold(n)
                if isinstance(s, str):
                    line = getattr(n, "lineno", 0)
                    if s and line not in seen and len(hits) < 2000 and STRONG_SECRET_RE.search(s.replace("\\", "/")):
                        seen.add(line)
                        hits.append((line, s[:200]))      # only a short preview is ever shown
                if s is not None:
                    memo[id(n)] = s
                    held[0] += size(s)
                    if held[0] > PY_FOLD_MAX_HELD:
                        return [], "too much text held for secret-path folding"
            for c in ast.iter_child_nodes(n):            # a child's value is only ever read by its parent
                old = memo.pop(id(c), None)
                if old is not None:
                    held[0] -= size(old)
    except (MemoryError, RecursionError):
        return [], "ran out of room during secret-path folding"
    return sorted(hits), ""


def _toml_strip_comments(text: str) -> str:
    """TOML text with # comments removed. Strings are tracked properly: basic and multi-line basic strings
    with backslash escapes, literal and multi-line literal strings without; a # inside any of them is kept."""
    out, i, n, q = [], 0, len(text), None
    dq3, sq3 = chr(34) * 3, chr(39) * 3
    while i < n:
        ch = text[i]
        if q is None:
            if text.startswith(dq3, i) or text.startswith(sq3, i):
                q = text[i:i + 3]
                out.append(q)
                i += 3
                continue
            if ch in (chr(34), chr(39)):
                q = ch
            elif ch == '#':
                while i < n and text[i] != chr(10):
                    i += 1
                continue
            out.append(ch)
            i += 1
            continue
        if ch == chr(92) and q in (chr(34), dq3):
            out.append(text[i:i + 2])
            i += 2
            continue
        if len(q) == 3 and text.startswith(q, i) and text[i + 3:i + 4] != q[0]:   # close on the LAST 3 of a quote run
            out.append(q)
            i += 3
            q = None
            continue
        if len(q) == 1 and (ch == q or ch == chr(10)):
            q = None
        out.append(ch)
        i += 1
    return ''.join(out)


def _pep517(text: str):
    """(backend_path list, build_backend) from pyproject.toml, or None when it can't be parsed."""
    try:
        import tomllib                                    # Python 3.11+
    except ImportError:
        # 3.10 has no TOML reader: look for the keys anywhere (inline tables and dotted keys included). Escaped
        # key spellings are not decoded here, so a pyproject.toml with escapes counts as unparsed.
        if "\\u" in text or "\\U" in text:
            return None
        body = _toml_strip_comments(text)                # a commented-out key must not count (or hide the real one)
        bps = re.findall(r"(?s)backend-path[\"']?\s*=\s*\[(.{0,2000}?)\]", body)
        bes = set(re.findall(r"build-backend[\"']?\s*=\s*[\"']([^\"'\n]{1,200})", body))
        if len(bes) > 1:
            return None                                  # two different backends: can't tell which one runs
        paths = [x for bp in bps[:16] for x in re.findall(r"[\"']([^\"']*)[\"']", bp)]
        return paths, (next(iter(bes)) if bes else None)
    try:
        doc = tomllib.loads(text)
    except (ValueError, RecursionError):
        return None
    bs = doc.get("build-system") if isinstance(doc, dict) else None
    if not isinstance(bs, dict):
        return [], None
    bp = bs.get("backend-path")
    be = bs.get("build-backend")
    return ([x for x in bp if isinstance(x, str)] if isinstance(bp, list) else [], be if isinstance(be, str) else None)


def _backend_dirs(pyproject: str, backend_path: list) -> list:
    """The backend-path folders, which PEP 517 puts on sys.path (absolute imports in the backend start there)."""
    import posixpath
    root = posixpath.dirname(pyproject)
    out = []
    for bp in backend_path[:16]:
        d = posixpath.normpath(posixpath.join(root, bp)) if bp not in ("", ".") else (root or ".")
        out.append("" if d == "." else d)
    return out


def _backend_files(pyproject: str, backend_path: list, backend: str | None) -> list:
    """Repo files Python runs to import the local build backend: the module itself and every parent package's
    __init__.py (importing tools.build runs tools/__init__.py first)."""
    import posixpath
    if not backend:
        return []
    parts = [p for p in backend.split(":", 1)[0].strip().split(".") if p][:16]
    if not parts:
        return []
    root = posixpath.dirname(pyproject)
    out = []
    for bp in backend_path[:16]:
        d = posixpath.normpath(posixpath.join(root, bp)) if bp not in ("", ".") else (root or ".")
        d = "" if d == "." else d
        rels = ["/".join(parts[:k]) + "/__init__.py" for k in range(1, len(parts))]
        rels += ["/".join(parts) + ".py", "/".join(parts) + "/__init__.py"]
        out += [posixpath.join(d, r) if d else r for r in rels]
    return out


def _secret_echo(ln: str) -> bool:
    """echo/printf/cat and a ${{ secrets.X }} in the same command (split at ; & |), linear with no length cap."""
    if "secrets." not in ln:
        return False
    for seg in re.split(r"[;&|\n]", ln):
        m = re.search(r"\b(?:echo|printf|cat)\b", seg)
        if m and re.search(r"\$\{\{\s*secrets\.", seg[m.end():]):
            return True
    return False


def _mostly_text(data: bytes) -> bool:
    """True when a file with NUL bytes is still text: few NULs, and the rest decodes as UTF-8."""
    sample = data[:65536]
    nuls = sample.count(b"\x00")
    if nuls > 16 and nuls * 50 > len(sample):    # many NULs and more than 2% of the file: a real binary
        return False
    rest = sample.replace(b"\x00", b"").decode("utf-8", errors="replace")
    if not rest:
        return False                             # nothing but NULs: not text
    bad = rest.count("�") + sum(1 for c in rest if ord(c) < 9 or 13 < ord(c) < 32)
    return bad * 50 <= max(len(rest), 1)


def _starts_here(rx, ln: str, lines: list, i: int, span: int = 3) -> bool:
    """rx matches line i on its own, or a match that STARTS on line i when the next lines are joined with single
    spaces (a sentence or call wrapped over lines). Matches starting on a later line are that line's to report."""
    if rx.search(ln):
        return True
    if span < 2 or i >= len(lines):
        return False
    head = " ".join(ln.split())
    joined = " ".join(" ".join(x.split()) for x in [ln] + lines[i:i + span - 1])
    m = rx.search(joined)
    return bool(m) and m.start() < len(head)


def _pipe_lines(lines: list) -> list:
    """Shell lines joined where the shell itself continues them: a trailing backslash or a trailing pipe. After a
    pipe the shell skips blank and comment lines to find the next command, so those are skipped too (an outside review)."""
    out, buf, start = [], "", 0
    for i, ln in enumerate(lines, 1):
        if not buf:
            start = i
        s = ln.rstrip()
        if buf.endswith("| ") and (not s.strip() or s.lstrip().startswith("#")):
            continue
        # a trailing pipe, maybe followed by a comment (which hides a trailing "\" too); a comment line is not a pipe
        pm = None if s.lstrip().startswith("#") else re.search(r"(?<![|\\])\|[ \t]*(?:#.*)?$", s)
        if (pm or s.endswith("\\")) and len(buf) < STAGED_LINE_MAX:
            buf += (s[:pm.start() + 1] if pm else s[:-1]) + " "
            continue
        out.append((start, buf + ln))
        buf = ""
    if buf:
        out.append((start, buf))
    return out


_PARSE_CACHE = {"text": None, "res": (None, "")}


def _dotted_bomb(text: str) -> bool:
    """True when one name has more than 2000 dots, spaces around the dots included (a . b . c): Python's own
    parser takes seconds to minutes on it. One linear token pass; two words in a row (prose) or other punctuation
    ends a run (outside review, Dec 7 2026)."""
    if text.count(".") <= 2000:
        return False
    run, prev_word = 0, False
    for m in re.finditer(r"\.|\w+|[^\w.\s\\]", text):
        tok = m.group()
        if tok == ".":
            run += 1
            if run > 2000:
                return True
            prev_word = False
        elif tok[0] == "_" or tok[0].isalnum():
            if prev_word:
                run = 0
            prev_word = True
        else:
            run, prev_word = 0, False
    return False


def _parse_cached(text: str):
    """_parse_big_stack, parsed once per file even when two checks need the tree."""
    if _PARSE_CACHE["text"] is not text:
        # One dotted name with thousands of parts takes Python's own parser many seconds (24 s on 100 KB in 0.4.1);
        # no honest code has one, so it is "too deep" (a gap) before parsing. One linear pass over word runs.
        bomb = _dotted_bomb(text)
        _PARSE_CACHE["text"], _PARSE_CACHE["res"] = text, ((None, "deep") if bomb else _parse_big_stack(text))
    return _PARSE_CACHE["res"]


def _py_import_specs(text: str, sb) -> bool:
    """Add to sb the specs of every module a Python file imports that could be the repo's own, read with ast so
    comments, ';', 'if x: import y' and imports over several lines all count (outside review, Dec 7 2026). './x' or
    '../x' = relative to the file; '~x' = an absolute import (resolved later from the file's folder, the entry
    script's folder and the repo root). Every package on a dotted path is listed, because importing a.b runs
    a/__init__.py first; even a stdlib name, because a repo folder html/ shadows the stdlib's. Bounded: sb stops
    at IMPORTS_PER_FILE + 1 names and a too-deep name trips sb.cut (a gap, never a pass). False when the file
    doesn't parse as Python."""
    if len(text) > PY_FOLD_MAX_BYTES:
        sb.cut = True                            # too big to read its imports: a gap, never a pass
        return False
    tree, err = _parse_cached(text)
    if tree is None:
        if err == "deep":
            sb.cut = True                        # Python that is too deep to parse: its imports are a gap
        return False
    for node in ast.walk(tree):
        if sb.cut:
            break
        if isinstance(node, ast.Import):
            for name in dict.fromkeys(a.name for a in node.names):
                if sb.cut:
                    break
                sb.dotted("~", name.split("."))
        elif isinstance(node, ast.ImportFrom):
            parts = node.module.split(".") if node.module else []
            if node.level > 64:
                sb.cut = True
                break
            pre = ("./" if node.level == 1 else "../" * (node.level - 1)) if node.level else "~"
            if not node.level and not parts:
                continue
            sb.dotted(pre, parts)
            for name in dict.fromkeys(a.name for a in node.names):   # each name once (outside review: x,x,x...)
                if sb.cut:
                    break
                if name != "*":
                    sb.dotted(pre, parts + [name], whole_only=True)
    return True


class _Specs:
    """Collects import specs with hard limits: IMPORTS_PER_FILE + 1 unique specs at most, dotted names of at most
    64 parts and 1000 characters. Going past a limit sets cut, which the caller turns into a gap."""

    def __init__(self):
        self.out, self.seen, self.cut = [], set(), False

    def add(self, spec: str) -> None:
        if self.cut or spec in self.seen:
            return
        if len(spec) > 1000 or len(self.out) > IMPORTS_PER_FILE:
            self.cut = True
            return
        self.seen.add(spec)
        self.out.append(spec)

    def dotted(self, pre: str, parts: list, whole_only: bool = False) -> None:
        if len(parts) > 64:
            self.cut = True
            return
        for k in (range(len(parts), len(parts) + 1) if whole_only else range(1, len(parts) + 1)):
            if self.cut:
                return
            self.add(pre + "/".join(parts[:k]))


_PY_RISKY = {"subprocess", "pty", "ctypes", "importlib", "urllib", "requests", "httpx", "aiohttp", "socket", "ftplib",
             "telnetlib"}
_OS_EXEC = re.compile(r"system|popen|exec\w*|spawn\w*|fork\w*")


def _py_exec_hit(text: str, lines: list):
    """(line, text) of the first thing a Python file does that runs commands, evaluates code or reaches the
    network, read from its syntax tree, so a word inside a string or a comment never counts (an outside review:
    install_requires=["requests"] made a plain setup.py RED). None = nothing found; False = it doesn't parse
    (the caller falls back to the line rule)."""
    if len(text) > PY_FOLD_MAX_BYTES:
        return False
    tree, _err = _parse_cached(text)
    if tree is None:
        return False
    os_names, bi_names = {"os", "posix", "nt"}, {"builtins", "__builtins__"}
    for node in ast.walk(tree):                  # aliases first: import os as o, import builtins as b (an outside review)
        if isinstance(node, ast.Import):
            for a in node.names:
                if a.asname and a.name in ("os", "posix", "nt"):
                    os_names.add(a.asname)
                if a.asname and a.name == "builtins":
                    bi_names.add(a.asname)
    os_or_bi = os_names | bi_names
    hit = 0
    for node in ast.walk(tree):
        ln = 0
        if isinstance(node, ast.ImportFrom) and not node.level and node.module == "builtins":
            if {a.name for a in node.names} & {"exec", "eval", "compile", "__import__", "*"}:
                ln = node.lineno
        elif isinstance(node, ast.Attribute) and node.attr in ("exec", "eval", "compile", "__import__") and \
                isinstance(node.value, ast.Name) and node.value.id in bi_names:
            ln = node.lineno
        elif isinstance(node, ast.Attribute) and node.attr == "client" and isinstance(node.value, ast.Name) and \
                node.value.id == "http":
            ln = node.lineno
        elif isinstance(node, ast.Subscript) and isinstance(node.value, ast.Name) and node.value.id == "__builtins__":
            ln = node.lineno
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "getattr" and \
                node.args and isinstance(node.args[0], ast.Name) and node.args[0].id in os_or_bi:
            ln = node.lineno
        elif isinstance(node, ast.Import):
            if any(a.name.split(".")[0] in _PY_RISKY or a.name == "http.client" for a in node.names):
                ln = node.lineno
        elif isinstance(node, ast.ImportFrom) and not node.level and node.module:
            top = node.module.split(".")[0]
            names = {a.name for a in node.names}
            if (top in _PY_RISKY or node.module == "http.client" or (node.module == "http" and "client" in names)
                    or (node.module in ("os", "posix", "nt") and any(_OS_EXEC.fullmatch(n) for n in names))):
                ln = node.lineno
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in (
                "exec", "eval", "compile", "__import__"):
            ln = node.lineno
        elif (isinstance(node, ast.Attribute) and _OS_EXEC.fullmatch(node.attr) and isinstance(node.value, ast.Name)
              and node.value.id in os_names):
            ln = node.lineno
        if ln and (not hit or ln < hit):
            hit = ln
    if not hit:
        return None
    return hit, (lines[hit - 1][:140] if 0 < hit <= len(lines) else "")


def _py_local_imports(s: str, sb) -> None:
    """Fallback for a file that doesn't parse: the same specs as _py_import_specs, from one line read as text
    (comments cut off, ';'-separated statements split), into the same bounded collector."""
    for part in s.split("#", 1)[0].split(";"):
        part = part.strip()
        for _ in range(8):                       # 'if x: try: import y' : a few compound headers, never a loop
            if part.startswith(("if ", "else:", "try:", "with ")) and ":" in part:
                part = part.split(":", 1)[1].strip()
            else:
                break
        _py_line_imports(part, sb)
        if sb.cut:
            return


def _py_line_imports(s: str, sb) -> None:
    if len(s) > 400 and re.match(r"(?:import|from)\s", s):
        sb.cut = True                            # an import line too long to read here: a gap, never skipped
        return
    if re.match(r"from\s+\.{65,}", s):
        sb.cut = True                            # deeper than any real package: a gap, never expanded
        return
    m = PY_FROM_RE.match(s)
    if m:
        dots, mod, names = m.group(1), (m.group(2) or ""), m.group(3)
        base = ("./" if len(dots) == 1 else "../" * (len(dots) - 1)) if dots else "~"
        parts = [p for p in mod.split(".") if p]
        sb.dotted(base, parts)
        for name in names.strip("() ").split(","):
            name = name.strip().split(" as ")[0].strip()
            if re.fullmatch(r"[A-Za-z_]\w{0,100}", name):
                sb.dotted(base, parts + [name], whole_only=True)
            if sb.cut:
                return
        return
    m = PY_IMPORT_RE.match(s)
    if m:
        for part in m.group(1).split(","):
            mod = part.strip().split(" as ")[0].strip()
            if re.fullmatch(r"[A-Za-z_][\w.]{0,200}", mod):
                sb.dotted("~", mod.split("."))
            if sb.cut:
                return


def check_file(path: str, data: bytes, out: list, marks: dict | None = None) -> None:
    _PARSE_CACHE["text"], _PARSE_CACHE["res"] = None, (None, "")     # never hold another file's tree
    ext = _ext(path)
    for magic, what in MAGIC:
        if data.startswith(magic) and ext not in BINARY_EXT and ext not in (".exe", ".dll"):
            finding(out, "high", "magic-mismatch", path, 1, f"a {what} hiding behind a '{ext or 'no'}' extension")
            return
    if ext in BINARY_EXT:
        if marks is not None and len(marks.setdefault("binary", set())) < 100_000:
            marks["binary"].add(path)
        return
    if b"\x00" in data:
        # A NUL byte made a text file look binary and skip every check, while bash and AI readers still read it
        # (an outside review, Dec 7 2026). A file that is read or run as text is never skipped for it: it is read with the NULs
        # removed and the NUL is reported. Only a file with no text role that is mostly binary is skipped.
        b0 = path.rsplit("/", 1)[-1].lower()
        high = (bool(AGENT_FILE_RE.search(path)) or ext in SHELL_EXT or bool(MCP_NAME_RE.search(path))
                or bool(re.search(r"(^|/)\.github/workflows/", path)) or path.endswith(".vscode/tasks.json")
                or b0 in ("package.json", "setup.py", "pyproject.toml", "makefile", "justfile", "dockerfile", "devcontainer.json")
                or data.lstrip(b"\x00\xef\xbb\xbf\xff\xfe")[:64].replace(b"\x00", b"").startswith(b"#!"))
        if not (high or ext in CODE_EXT or ext in DOC_EXT) and not _mostly_text(data):
            if marks is not None and len(marks.setdefault("binary", set())) < 100_000:
                marks["binary"].add(path)
            return
        nul_line = data[:data.index(b"\x00")].count(b"\n") + 1
        data = data.replace(b"\x00", b"")
        finding(out, "high" if high else "medium", "nul-in-text", path, nul_line,
                "a NUL byte inside a text file (a trick to make scanners skip it as binary)")
    text = data.decode("utf-8", errors="replace")
    lines = text.splitlines()
    base = path.rsplit("/", 1)[-1]
    py_hit = _py_exec_hit(text, lines) if (ext in (".py", ".pyw") and marks is not None) else False
    is_agent = bool(AGENT_FILE_RE.search(path))
    is_doc = ext in DOC_EXT
    # install / build hooks
    if base == "package.json":
        # Read as real JSON, so an escaped key (post\u0069nstall) is the hook it decodes to (an outside tester, Dec 7 2026).
        hooks, sc = None, None
        try:
            pj = json.loads(text)
            sc = pj.get("scripts") if isinstance(pj, dict) else None
            hooks = [(k, v) for k, v in sc.items() if k in NPM_HOOKS and isinstance(v, str)] if isinstance(sc, dict) else []
        except (ValueError, RecursionError):
            finding(out, "medium", "unparsed-manifest", path, 1, "package.json is not valid JSON: its install hooks could not be checked reliably")
        if hooks is None:
            hooks = [(m.group(1), m.group(2)) for m in
                     re.finditer(r'"(preinstall|install|postinstall|prepublish|preuninstall|postuninstall|prepare|preprepare|postprepare|prepack|postpack)"\s*:\s*"([^"]*)"', text)]
        scripts = sc if isinstance(sc, dict) else {}
        import posixpath
        root = posixpath.dirname(path)
        for hook, cmd in hooks:
            at = text.find('"' + hook + '"')
            at = at if at >= 0 else max(text.find('"scripts"'), 0)
            cmds, chain_cut = _hook_commands(scripts, cmd)      # follows npm/yarn/pnpm/bun run chains
            joined = "\n".join(cmds)
            sev = "medium"                       # a plain hook is common; downloads/decoding make it critical below
            # Only a chain made ENTIRELY of known build commands is low; "# build" in a comment no longer counts (an outside review).
            if hook == "prepare" and cmds and all(_plain_build(c) for c in cmds):
                sev = "low"
            if any(_hook_inline(c) for c in cmds) or SENS_RE.search(joined):
                sev = "critical"
            finding(out, sev, "install-hook", path, text[:at].count("\n") + 1, f"npm '{hook}' runs on install", f'"{hook}": "{cmd}"'[:300])
            if marks is not None:
                targets = marks.setdefault("hooktargets", [])
                done = marks.setdefault("hookseen", set())
                for c in cmds:
                    found, tcut = _hook_targets(c, root)
                    chain_cut = chain_cut or tcut
                    for t, direct in found:
                        if (path, hook, t, direct) in done:
                            continue
                        counts = marks.setdefault("hookcount", {})
                        if counts.get(path, 0) >= HOOK_TARGET_MAX:
                            chain_cut = True
                            break
                        counts[path] = counts.get(path, 0) + 1
                        done.add((path, hook, t, direct))
                        targets.append((hook, [t + e for e in HOOK_EXTS], path, direct))
                if chain_cut and len(marks.setdefault("gaps", [])) < 50:
                    marks["gaps"].append(f"{safe(path)}: install hooks only partly followed (too many scripts or files)")
    if base == "pyproject.toml":
        # A local PEP 517 backend (backend-path) means installing runs this repository's own code (an outside tester, Dec 7 2026).
        pep = _pep517(text)
        if pep is None:
            finding(out, "medium", "unparsed-manifest", path, 1, "pyproject.toml is not valid TOML: its build steps could not be checked reliably")
        elif pep[0]:
            shown_be = pep[1] if pep[1] and re.fullmatch(r"[A-Za-z0-9_.:-]{1,60}", pep[1]) else "(unusual name)"
            finding(out, "medium", "install-hook", path, 1, f"builds with code from this repository (local build backend '{shown_be}')")
            if marks is not None:
                marks.setdefault("backend", []).append((_backend_files(path, pep[0], pep[1]), _backend_dirs(path, pep[0])))
    if base == "setup.py":
        if "cmdclass" in text:
            finding(out, "medium", "install-hook", path, 1, "setup.py replaces install steps (cmdclass)")
        if marks is not None:                    # setup.py and every local module it imports: checked in scan()
            marks.setdefault("setup_py", []).append(path)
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
        for i, ln in _logical_lines(lines):        # a run: step continued with "\" is one command (an outside review)
            if _secret_echo(ln):
                finding(out, "high", "gha-secret-echo", path, i, "prints a secret into the log", ln)
            elif re.search(r"\$\{\{\s*secrets\.", ln) and (NET_RE.search(ln) or SINK_RE.search(ln)):
                # Medium: a workflow runs in the repo's own CI with its own secrets, not on the machine installing it.
                finding(out, "medium", "gha-secret-sent", path, i, "sends a secret over the network in a workflow", ln)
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
        # download-and-run (checked on joined shell lines below) / decode-and-run, also split over up to 3 lines
        low = ln.lower()                         # a decode-and-run starts with one of these words on its first line
        if ("eval" in low or "exec" in low or "function" in low) and _starts_here(DECODE_EXEC, ln, lines, i):
            finding(out, "high", "decode-and-run", path, i, "decodes hidden code and runs it", ln)
        # prompt injection in agent-facing files, also a sentence wrapped onto the next line (an outside review, Dec 7 2026)
        if is_agent:
            for rx, why in INJ:
                if _starts_here(rx, ln, lines, i, 2):
                    near = "\n".join(lines[max(0, i - 1 - WINDOW):i + WINDOW])   # instructions split over lines
                    sev = "critical" if (SENS_RE.search(near) or SINK_RE.search(near)) else "high"
                    finding(out, sev, "agent-injection", path, i, why, ln)
                    break
        if has_mcp and _starts_here(POISON_RE, ln, lines, i, 2):
            finding(out, "high", "tool-poisoning", path, i, "hidden instructions in a tool description", ln)
    for i, ln in _pipe_lines(lines):             # a download continued onto the next line into a shell is one command
        if PIPE_SHELL.search(ln):
            finding(out, "low" if is_doc else "medium" if base.lower() in ("makefile", "justfile") else "high",
                    "download-and-run", path, i, "downloads something and runs it", ln)
    if "curl" in text or "wget" in text:          # download saved to a file, then that file run later (Dec 7 2026)
        staged, cut = _staged_downloads(lines)
        for i, ln in staged:
            finding(out, "low" if is_doc else "medium" if base.lower() in ("makefile", "justfile") else "high",
                    "download-then-run", path, i, "downloads a file and runs it on a later line", ln)
        shellish = ext in SHELL_EXT or base.lower() in ("makefile", "justfile", "dockerfile") or text.startswith("#!")
        if cut and shellish and marks is not None:
            marks.setdefault("gaps", []).append(f"{safe(path)}: only partly checked for downloads run later (very long line or too many downloads)")
    if marks is not None:                        # any text file can be what an install hook runs (any extension, or none)
        ex = marks.setdefault("docexec" if is_doc else "anyexec", {})
        imps = marks.setdefault("imports", {})
        mine, mine_seen = [], set()
        js_ext = (".js", ".cjs", ".mjs", ".ts", ".mts", ".cts", ".jsx", ".tsx")
        is_js, is_py = ext in js_ext, ext in (".py", ".pyw")
        langs = (JS_EXEC_RE,) if is_js else (PY_EXEC_RE,) if is_py else (JS_EXEC_RE, PY_EXEC_RE)
        masked = None
        if is_py and py_hit is False:            # it doesn't parse (Python 2?): aliases too, o.system after import os as o
            mtext = _py_mask(text) if len(text) <= PY_FOLD_MAX_BYTES else None   # code, not strings or comments
            alias_rx = _py_alias_rx(mtext if mtext is not None else text)
            if alias_rx is not None:
                langs = langs + (alias_rx,)
            if mtext is not None:
                masked = mtext.splitlines()
            if len(marks.setdefault("pyparsefail", set())) < 100_000:
                marks["pyparsefail"].add(path)
        comment = ("//",) if is_js else ("#",) if is_py else ("//", "#")
        if py_hit and len(ex) < 100_000:
            ex.setdefault(path, py_hit)
        in_block = False
        for i, ln in enumerate(lines, 1):
            s = ln.strip()
            # Skip only what is surely a comment, and never cut text out of a line that is checked (a "/*" inside a
            # string must not hide code). A line inside a /* block that starts on its own line is skipped until */.
            if not is_py:
                if in_block:
                    if "*/" not in s:
                        continue
                    s, in_block = s.split("*/", 1)[1].strip(), False
                if s.startswith("/*") and "*/" not in s:
                    in_block = True
                    continue
            if not s or s.startswith(comment):
                continue
            chk = masked[i - 1] if masked is not None and i <= len(masked) else s
            if py_hit is False and path not in ex and len(ex) < 100_000 and any(rx.search(chk) for rx in langs):
                ex[path] = (i, ln[:140])
            if not is_doc and len(mine) <= IMPORTS_PER_FILE and ("require" in s or "import" in s or "from" in s):
                for m in LOCAL_IMPORT_RE.finditer(s):           # duplicates never count toward the cap (an outside review)
                    if m.group(1) not in mine_seen:
                        mine_seen.add(m.group(1))
                        mine.append(m.group(1))
        if not is_doc and (is_py or ext == ""):     # Python imports, read with the parser (extensionless scripts too)
            sb = _Specs()
            if not _py_import_specs(text, sb) and is_py:
                for ln in lines:
                    _py_local_imports(ln.strip(), sb)
                    if sb.cut:
                        break
            mine.extend(sp for sp in sb.out if sp not in mine_seen)
            if sb.cut:
                marks.setdefault("imports_cut", set()).add(path)
        if len(mine) > IMPORTS_PER_FILE:
            marks.setdefault("imports_cut", set()).add(path)
        if (mine or path in marks.get("imports_cut", ())) and len(imps) < 100_000:
            imps[path] = mine[:IMPORTS_PER_FILE]     # a cut file is always reached, so its cut becomes a gap
    # every line of code that names a secret file, and every real network call: scan() pairs them across
    # the whole repo. The path and the open() may sit on different lines, so naming the file is enough.
    if marks is not None and (ext in CODE_EXT or base.lower() in ("makefile", "justfile")):
        first_mark = len(marks["read"])
        if ext == ".py" and py_hit and len(marks.setdefault("pyexec", {})) < 50_000:
            marks["pyexec"].setdefault(path, py_hit)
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
            if ext == ".py" and py_hit is False and path not in marks.setdefault("pyexec", {}) and len(marks["pyexec"]) < 50_000 and PY_EXEC_RE.search(
                    masked[i - 1] if masked is not None and i <= len(masked) else ln):   # code, not quoted examples
                marks["pyexec"][path] = (i, ln[:140])
        if ext in (".py", ".pyw"):                             # a secret path built from pieces (an outside tester, Dec 7 2026)
            literal = {ln_no for p, ln_no, _ in marks["read"][first_mark:] if p == path}
            built_paths, gap = _py_secret_paths(text)
            if gap and len(marks.setdefault("gaps", [])) < 50:
                marks["gaps"].append(f"{safe(path)}: {gap}")
            for i, built in built_paths:
                if i in literal:
                    continue
                if len(marks["read"]) < SECRET_MARK_MAX + MAX_FINDINGS:
                    marks["read"].append((path, i, f"(a secret path built from pieces: {built[:100]})"))
                else:
                    marks["cut"] = True
        if ext in (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".mts", ".cts"):   # the same, in JavaScript
            literal = {ln_no for p, ln_no, _ in marks["read"][first_mark:] if p == path}
            built_paths, home_reads, gap = _js_secret_paths(text)
            if gap and len(marks.setdefault("gaps", [])) < 50:
                marks["gaps"].append(f"{safe(path)}: {gap}")
            for i, built in built_paths:
                if i in literal:
                    continue
                if len(marks["read"]) < SECRET_MARK_MAX + MAX_FINDINGS:
                    marks["read"].append((path, i, f"(a secret path built from pieces: {built[:100]})"))
                else:
                    marks["cut"] = True
            hr = marks.setdefault("homeread", [])
            for i, t in home_reads:
                if len(hr) < SECRET_MARK_MAX:
                    hr.append((path, i, t))
                else:
                    marks["cut"] = True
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
    # a GREEN that still has findings or unread files (a newcomer review, Dec 7 2026)
    "GREEN_WITH_NOTES": "no findings that triggered a higher verdict. Review the findings and skipped files below. "
                        "Not a safety guarantee",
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
    agents read this output (outside review, Dec 6 2026)."""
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
    for path, line, text in marks.get("homeread", [])[:SECRET_MARK_MAX]:   # a person looks: never GREEN
        p, i = next((n for n in nets if n[0] != path), nets[0])
        finding(out, "medium", "home-file-read-sent-elsewhere", path, line,
                f"reads a file in the home folder whose name we could not work out; {safe(p)[:80]}:{i} sends over "
                "the network", text)
    return out, truncated


def verdict(findings: list) -> str:
    worst = max((SEV.index(f["sev"]) for f in findings if not f.get("allowed")), default=0)
    return "RED" if worst >= SEV.index("high") else "YELLOW" if worst >= SEV.index("medium") else "GREEN"


# ---------------------------------------------------------------- reading a repo (never executing it)

def _safe_path_dirs() -> list[str]:
    """PATH entries minus empty ones, "." and the current folder. On Windows, starting "git" by bare name
    searches the CURRENT folder first, so a planted git.exe in the repo being checked would run (outside review)."""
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
        try:
            cap = min([want] + [v for v in resource.getrlimit(which) if v != resource.RLIM_INFINITY])
            resource.setrlimit(which, (cap, cap))
        except (ValueError, OSError):
            # macOS refuses RLIMIT_AS (found by CI, Dec 7 2026). The other caps and the job's timeout still hold;
            # failing here would stop git from starting at all.
            pass
    # No RLIMIT_NPROC: it counts EVERY process the user owns, not just ours, so on a busy account git could
    # not fork its https helper at all (found by an outside tester). Time, CPU and file size stay capped, and memory too
    # where the system allows it (macOS refuses the memory cap).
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


def _is_link(path: str) -> bool:
    """True for symlinks AND Windows reparse points (NTFS junctions, mount points, app links): never followed.
    os.path.islink misses junctions on Windows (Daybreak finding #8, Dec 22 2026)."""
    if os.path.islink(path):
        return True
    if hasattr(os.path, "isjunction") and os.path.isjunction(path):
        return True
    if os.name == "nt":
        try:
            st = os.lstat(path)
        except OSError:
            return False
        if getattr(st, "st_reparse_tag", 0):
            return True
        return bool(getattr(st, "st_file_attributes", 0) & 0x400)   # FILE_ATTRIBUTE_REPARSE_POINT
    return False


def _final_path(fd: int):
    """Windows: the real path the OS opened for this file descriptor (junctions and links resolved), or None."""
    import ctypes
    import msvcrt
    from ctypes import wintypes
    buf = ctypes.create_unicode_buffer(32768)
    n = ctypes.windll.kernel32.GetFinalPathNameByHandleW(wintypes.HANDLE(msvcrt.get_osfhandle(fd)), buf, 32768, 0)
    if n == 0 or n >= 32768:
        return None
    p = buf.value
    if p.startswith("\\\\?\\UNC\\"):
        return "\\\\" + p[8:]
    return p[4:] if p.startswith("\\\\?\\") else p


def _inside_root(fd: int, base: str) -> bool:
    """True when the opened file really lives inside root. Windows has no openat/O_NOFOLLOW, so a folder on the way
    could be swapped for a junction after it was checked: this proves containment after the open (Codex review,
    Dec 22 2026). Elsewhere the dir_fd walk already guarantees it."""
    if os.name != "nt":
        return True
    try:
        fp = _final_path(fd)
    except (OSError, AttributeError, ValueError):
        return False
    if not fp:
        return False
    base = os.path.normcase(base).rstrip("\\") + "\\"     # resolved ONCE at the start of the walk (Codex review)
    return os.path.normcase(fp).startswith(base)


def files_from_folder(root: str):
    if _is_link(root):
        raise RuntimeError("the folder itself is a symlink")
    if hasattr(os, "fwalk") and os.open in os.supports_dir_fd:
        yield from _files_from_folder_fd(root)
        return
    yield from _files_from_folder_paths(root, os.path.realpath(root) if os.name == "nt" else root)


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


def _files_from_folder_paths(root: str, base: str | None = None):
    import stat
    errors = []
    expected, visited = set(), set()
    for dp, dns, fns in os.walk(root, followlinks=False, onerror=lambda e: errors.append(e)):
        visited.add(os.path.normpath(dp))
        dns[:] = [d for d in dns if d not in SKIP_DIRS]
        for d in list(dns):
            if _is_link(os.path.join(dp, d)):
                yield os.path.relpath(os.path.join(dp, d), root).replace(os.sep, "/"), None, "symlink (not followed)"
                dns.remove(d)
        expected.update(os.path.normpath(os.path.join(dp, d)) for d in dns)
        for fn in fns:
            full = os.path.join(dp, fn)
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            if _is_link(full):              # Windows has no O_NOFOLLOW: refuse links and reparse points before opening
                yield rel, None, "symlink (not followed)"
                continue
            try:
                fd = os.open(full, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
            except OSError:
                yield rel, None, "symlink (not followed)" if _is_link(full) else "skipped: cannot open"
                continue
            try:
                st = os.fstat(fd)
                try:
                    lst = os.lstat(full)
                except OSError:
                    lst = None
                if lst is None or (lst.st_ino, lst.st_dev) != (st.st_ino, st.st_dev):   # swapped after the check
                    yield rel, None, "skipped: changed while reading (not read)"      # a gap, never "just a link"
                    continue
                if not _inside_root(fd, base or root):
                    yield rel, None, "skipped: resolves outside the folder (not read)"
                    continue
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


def _hook_hit(cands: list, anyexec: dict, imports: dict, direct_docs: dict | None = None, cut: set | None = None,
              extra_dirs=(), binary: set | None = None, direct: bool = True, budget: list | None = None,
              parsefail: set | None = None):
    """((path, (line, text)) or None, gap): the first file reached from a hook's candidates that runs commands,
    following local imports up to IMPORT_HOPS hops. gap is "deep" when the chain goes deeper than that, "files" when
    it has more files than we follow, "" otherwise: the caller reports it so the verdict is INCOMPLETE, never GREEN. direct_docs: text/doc files that count only
    when an interpreter was pointed straight at them (node setup.txt)."""
    import posixpath
    frontier = [c for c in cands]
    seen = set()
    entry_dirs = {posixpath.dirname(c) for c in cands} | set(extra_dirs)   # where absolute imports start
    was_cut = was_bin = was_py2 = False
    budget = budget if budget is not None else [HOOK_FOLLOW_BUDGET]   # one budget per scan, shared by every hook
    budget[0] -= 1
    if budget[0] < 0:
        return None, "files"
    for hop in range(IMPORT_HOPS + 1):
        nxt = set()
        for c in frontier:
            if binary and c in binary and c not in seen and (hop > 0 or direct):
                was_bin = True                       # what runs here was skipped as binary: not read
            real = c in anyexec or c in imports or (hop == 0 and bool(direct_docs) and c in direct_docs) or \
                bool(parsefail and c in parsefail)
            if c in seen or not real:                # only files that exist count toward the cap
                continue
            if len(seen) >= 2000:
                return None, "files"                 # too many files to follow: a gap, never a pass
            seen.add(c)
            if c in anyexec:
                return (c, anyexec[c]), ""
            if hop == 0 and direct_docs and c in direct_docs:
                return (c, direct_docs[c]), ""
            if cut and c in cut:
                was_cut = True                       # this file imports more than we kept: not all was followed
            if parsefail and c in parsefail:
                was_py2 = True                       # Python the parser can't read (Python 2?): only the line rules ran
            for spec in imports.get(c, []):
                if spec.startswith("~"):             # absolute Python import: the file's folder, the entry's, the root
                    bases = {posixpath.dirname(c), "", *entry_dirs}
                    ts = [posixpath.normpath(posixpath.join(b, spec[1:])) if b else posixpath.normpath(spec[1:]) for b in bases]
                else:
                    ts = [posixpath.normpath(posixpath.join(posixpath.dirname(c), spec))]
                for t in ts:
                    if t.startswith(".."):
                        continue
                    budget[0] -= len(HOOK_EXTS)
                    if budget[0] < 0:
                        return None, "files"         # more paths than we follow: a gap, never a pass
                    for e in HOOK_EXTS:              # only files that exist go forward (outside review: memory)
                        p = t + e
                        if p not in seen and (p in anyexec or p in imports or (binary and p in binary)
                                              or (direct_docs and p in direct_docs) or (parsefail and p in parsefail)):
                            nxt.add(p)
        frontier = nxt
        if not frontier:
            break
    # Past the last hop: a real file we did not read through that runs code or imports more is a gap (Dec 7 2026).
    beyond = [c for c in frontier if c not in seen and (c in anyexec or c in imports or (binary and c in binary)
                                                        or (parsefail and c in parsefail))]
    return None, "deep" if beyond else "files" if was_cut else "binary" if was_bin else "py2" if was_py2 else ""


def scan(source, allow: list | None = None, today: str | None = None) -> dict:
    import hashlib
    from datetime import date
    findings, skipped, n, read, hashes, gaps = _Capped(4 * MAX_FINDINGS), [], 0, 0, {}, 0
    marks = {"read": [], "net": [], "cut": False}
    allow = allow if allow is not None else load_allow()
    day = today or date.today().isoformat()
    counted = 0                                  # findings that are NOT allowed: only these use the budget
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
        before = len(findings)
        findings.allowed_rules = {a["rule"] for a in allow if a.get("file") == path and a.get("sha256") == hashes[path]
                                  and a.get("review", "") >= day}
        try:
            check_file(path, data, findings, marks)
        except _Full:
            pass                                   # overflow: stop this file now; reported just below
        counted += sum(1 for f in apply_allow(findings[before:], hashes, allow, day) if not f.get("allowed"))
        if counted > MAX_FINDINGS or findings.overflow:
            skipped.append(f"stopped after {MAX_FINDINGS} findings: the rest was not checked")
            gaps += 1
            break
    findings = list(findings) + findings.allowed_items
    extra, cut = cross_file(findings, marks)
    findings = findings + extra
    pyexec = marks.get("pyexec", {})
    anyexec, imports = marks.get("anyexec", {}), marks.get("imports", {})
    shared = [HOOK_FOLLOW_BUDGET]
    for cands, bdirs in marks.get("backend", []):
        hit = next(((c, pyexec[c]) for c in cands if c in pyexec), None)
        deeper = ""
        if not hit:                                  # the backend's own local imports (an outside review, Dec 7 2026)
            hit, deeper = _hook_hit(cands, anyexec, imports, cut=marks.get("imports_cut"), extra_dirs=bdirs,
                                    binary=marks.get("binary"), budget=shared, parsefail=marks.get("pyparsefail"))
        if hit:
            finding(findings, "high", "install-time-code", hit[0], hit[1][0],
                    "the local build backend runs code or reaches the network at install", hit[1][1])
        elif deeper == "py2" and len(marks.setdefault("gaps", [])) < 50:
            marks["gaps"].append("the local build backend (or a file it imports) is not Python 3; not fully read")
        elif deeper and len(marks.setdefault("gaps", [])) < 50:
            marks["gaps"].append("the local build backend imports more than we follow; not all was read")
    for sp in marks.get("setup_py", []):
        hit, deeper = _hook_hit([sp], anyexec, imports, cut=marks.get("imports_cut"), binary=marks.get("binary"),
                                budget=shared, parsefail=marks.get("pyparsefail"))
        if hit:
            finding(findings, "high", "install-time-code", hit[0], hit[1][0],
                    "setup.py (or a module it imports) runs code or reaches the network at install", hit[1][1])
        elif deeper == "py2" and len(marks.setdefault("gaps", [])) < 50:
            marks["gaps"].append(f"{safe(sp)}: it (or a file it imports) is not Python 3, so it runs at install not fully read")
        elif deeper and len(marks.setdefault("gaps", [])) < 50:
            marks["gaps"].append(f"{safe(sp)}: imports more than we follow; not all was read")
    flagged = set()
    for hook, cands, _pj, direct in marks.get("hooktargets", []):   # the script an install hook runs, and what it imports
        hit, deeper = _hook_hit(cands, marks.get("anyexec", {}), marks.get("imports", {}),
                                marks.get("docexec", {}) if direct else {}, marks.get("imports_cut"),
                                binary=marks.get("binary"), direct=direct, budget=shared,
                                parsefail=marks.get("pyparsefail"))
        if deeper and not hit and ("deep", hook) not in flagged and len(marks.setdefault("gaps", [])) < 50:
            flagged.add(("deep", hook))
            marks["gaps"].append({"deep": f"npm '{hook}': its script imports more than {IMPORT_HOPS} levels deep; not all were read",
                                  "binary": f"npm '{hook}': what it runs was skipped as binary; not read",
                                  "py2": f"npm '{hook}': the Python it runs (or imports) is not Python 3; not fully read"}.get(
                                     deeper, f"npm '{hook}': its script imports too many files to follow; not all were read"))
        if hit and (hook, hit[0]) not in flagged:
            flagged.add((hook, hit[0]))
            finding(findings, "high", "install-hook-script", hit[0], hit[1][0],
                    f"the script npm '{hook}' runs at install (or a file it imports) runs commands or reaches the network",
                    hit[1][1])
    if cut:
        skipped.append(f"secret-file pairing stopped after {SECRET_MARK_MAX} lines: the rest was not paired")
        gaps += 1
    for note in marks.get("gaps", []):                # a check that ran out of room is a gap, never a silent pass
        skipped.append(note)
        gaps += 1
    findings = apply_allow(list(findings), hashes, allow, day)
    if len(findings) > MAX_FINDINGS:     # the cap holds for the WHOLE answer (Daybreak #9 + Codex review, Dec 22 2026):
        # after the cross-file and install checks and the allowlist; the ones not allowed and most severe are kept
        findings.sort(key=lambda f: (bool(f.get("allowed")), -SEV.index(f["sev"]) if f.get("sev") in SEV else 0))
        del findings[MAX_FINDINGS:]
        if not any(s.startswith("stopped after") for s in skipped if isinstance(s, str)):
            skipped.append(f"stopped after {MAX_FINDINGS} findings: the rest was not checked")
        gaps += 1
    v = verdict(findings)
    if v != "RED" and (read == 0 or gaps):          # an unread file is never GREEN
        v = "INCOMPLETE"
    return {"files": n, "read": read, "skipped": skipped, "findings": findings, "verdict": v}


JSON_SCHEMA = 1


def result_json(res: dict, label: str, show_text: bool = False) -> dict:
    """The result as plain data. Repo text stays out unless show_text, exactly like the text output."""
    shown = [f for f in res["findings"] if not f.get("allowed")]
    order = {s: i for i, s in enumerate(reversed(SEV))}
    return {
        **_json_base(label), "truncated": len(shown) > 5000,
        "verdict": res["verdict"], "exit": {"GREEN": 0, "YELLOW": 1, "RED": 2, "INCOMPLETE": 4}[res["verdict"]],
        "green_with_notes": res["verdict"] == "GREEN" and bool(shown or res["skipped"]),
        "files": res["files"], "read": res["read"], "not_read": list(res["skipped"]),
        "known_okay": len(res["findings"]) - len(shown),
        "findings": [{"severity": f["sev"], "rule": f["rule"], "file": f["file"], "line": f["line"], "why": f["why"],
                      **({"text": f["text"]} if show_text and f["text"] else {})}
                     for f in sorted(shown, key=lambda f: (order[f["sev"]], f["file"], f["line"]))[:5000]],
    }


def _json_base(target: str = "") -> dict:
    try:
        from hearthwatch import __version__
    except ImportError:                          # a standalone copy of this file
        __version__ = "standalone"
    return {"schema": JSON_SCHEMA, "tool": "hearthwatch", "version": __version__, "target": safe(str(target))[:200]}


def _emit_json(obj: dict) -> None:
    import json as _json
    print(_json.dumps(obj, ensure_ascii=True, sort_keys=True))


def main(argv: list[str]) -> int:
    show_text = "--show-text" in argv            # repo text is untrusted: off by default (agents read this output)
    as_json = "--json" in argv                    # one JSON object on stdout, for CI and other programs
    argv = [a for a in argv if a not in ("--show-text", "--json")]
    if len(argv) != 1:
        if as_json:
            _emit_json({**_json_base(), "verdict": "ERROR", "exit": 3, "reason": "expected one link or folder"})
        else:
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
                if as_json:
                    _emit_json({**_json_base(target), "verdict": "REFUSED", "exit": 3, "reason": bad})
                else:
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
        if as_json:
            _emit_json({**_json_base(target), "verdict": "ERROR", "exit": 3, "reason": f"{type(exc).__name__}{why}"})
        else:
            print(f"ERROR: could not check {safe(target)[:200]}: {type(exc).__name__}{why}")
        return 3
    finally:
        if tmp:
            shutil.rmtree(tmp, ignore_errors=True)
    order = {s: i for i, s in enumerate(reversed(SEV))}
    shown = [f for f in res["findings"] if not f.get("allowed")]
    meaning = MEANING["GREEN_WITH_NOTES"] if res["verdict"] == "GREEN" and (shown or res["skipped"]) else MEANING[res["verdict"]]
    code = {"GREEN": 0, "YELLOW": 1, "RED": 2, "INCOMPLETE": 4}[res["verdict"]]
    if as_json:
        _emit_json(result_json(res, safe(label), show_text))
        return code
    print(f"{res['verdict']}: {safe(label)}  ({meaning})")
    print(f"  checked: {res['read']} of {res['files']} files read, nothing run; binary files are checked by type, not content")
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
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
