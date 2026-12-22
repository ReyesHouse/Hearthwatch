#!/usr/bin/env python3
"""Hearthwatch: LEAKED-KEY SEARCH (report-only).

Reads git history (every commit) of the repos you list and the live secret files you list, and writes:
  <out_dir>/details.json  0600  (repo, commit, file, key TYPE, fingerprint): never the key itself
  <out_dir>/summary.json  0644  (counts only, no paths)
The most important line: a key-shaped string in git history whose fingerprint equals a key IN USE NOW
(in one of your live secret files) = a LIVE KEY LEAKED. Rotate it.
Run it as a user that can read those repos; it only reads, it never changes a repo.
Not covered: repos you didn't list, other machines, keys in shapes no pattern knows.
"""
import glob
import hashlib
import json
import os
import re
import subprocess
import sys
import time

from hearthwatch import config  # noqa: E402

REPOS = config.get("keys", "repos", [])
LIVE_SECRET_FILES = config.get("keys", "live_secret_files", [])
OUT = config.get_or("keys", "out_dir", lambda: config.state_dir("hearthwatch-keys"))
ALLOW = config.get_or("keys", "allowlist", lambda: os.path.join(config.settings_dir(), "keys-allow.json"))   # [{"fp", "reason", "review"}]

PATTERNS = {
    "private-key-block": r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY(?: BLOCK)?-----",
    "aws-access-key": r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
    "github-token": r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{60,}\b",
    "anthropic-key": r"\bsk-ant-[A-Za-z0-9_-]{30,}",
    "openai-key": r"\bsk-(?:proj-)?[A-Za-z0-9_-]{32,}",
    "slack-token": r"\bxox[abprs]-[A-Za-z0-9-]{10,}",
    "google-api-key": r"\bAIza[0-9A-Za-z_-]{35}\b",
    "telegram-bot-token": r"\b\d{8,10}:AA[A-Za-z0-9_-]{33}\b",
    "stripe-live-key": r"\b[rs]k_live_[A-Za-z0-9]{20,}",
    "cloudflare-token-near-name": r"(?i)(?:cf|cloudflare)[_ -]?(?:api)?[_ -]?token[\"' :=]+([A-Za-z0-9_-]{40})\b",
    "generic-assignment": r"(?i)\b(?:api[_-]?key|secret|token|password)\b[\"' ]*[:=][\"' ]*([A-Za-z0-9_\-/+]{24,})",
}
RX = {k: re.compile(v) for k, v in PATTERNS.items()}
TOKEN = re.compile(r"[A-Za-z0-9_\-/+:]{20,200}")



def _read_json(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def _read_text(path):
    with open(path, encoding="utf-8", errors="replace") as fh:
        return fh.read()

def fp(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()[:12]


def live_fingerprints() -> tuple[set, list]:
    out, errs = set(), []
    for pat in LIVE_SECRET_FILES:
        matches = glob.glob(pat)
        usable = [f for f in matches if os.path.isfile(f) and not re.search(r"\.bak|\.pre[-_.]|\.orig$|~$", os.path.basename(f))]
        if not usable:
            errs.append(f"live secret source matches no usable file: {pat}")
        for f in matches:
            if not os.path.isfile(f) or re.search(r"\.bak|\.pre[-_.]|\.orig$|~$", os.path.basename(f)):
                continue      # old backup copies are not "in use"
            try:
                text = _read_text(f)
            except OSError as exc:
                errs.append(f"live secret file unreadable: {f} ({type(exc).__name__})")
                continue
            for line in text.splitlines():
                val = line.split("=", 1)[1] if "=" in line else line
                for t in TOKEN.findall(val.strip().strip("\"'")):
                    out.add(fp(t))
    return out, errs


def scan_text_lines(lines, live: set):
    """lines: iterable of (where_dict, text). Yields findings without the key itself."""
    for where, text in lines:
        for typ, rx in RX.items():
            for m in rx.finditer(text):
                secret = m.group(1) if m.groups() and m.group(1) else m.group(0)
                if typ == "generic-assignment" and (secret.lower().startswith(("process.env", "os.environ"))
                                                    or secret.startswith("/") or len(set(secret)) < 8):
                    continue
                w = dict(where)
                if any(r.search(s) for s in _name_spellings(w.get("file", "")) for r in RX.values()):
                    w["file"] = "(file name contains a key-shaped string)"
                yield dict(w, type=typ, fp=fp(secret), live=fp(secret) in live)


# A repo's own .git/config could ask git to run a program (a signature verifier, a pager, an fsmonitor).
# These overrides win over repo config; system/global config is ignored. Nothing in the repo gets to run.
GIT_HARDENED = ["git", "-c", "safe.directory=*", "-c", "log.showSignature=false", "-c", "gpg.program=false",
                "-c", "gpg.ssh.program=false", "-c", "gpg.x509.program=false", "-c", "core.pager=cat",
                "-c", "core.fsmonitor=false", "-c", "diff.external=", "-c", "protocol.allow=never",
                # a repo's own settings must not shrink what we read: first commit shown, whole tree, normal prefixes
                "-c", "core.quotePath=false", "-c", "log.showRoot=true", "-c", "diff.relative=false", "-c", "diff.noprefix=false",
                "-c", "diff.mnemonicPrefix=false", "-c", "diff.ignoreSubmodules=none",
                "-c", "protocol.file.allow=never", "-c", "protocol.git.allow=never", "-c", "protocol.ssh.allow=never",
                "-c", "protocol.http.allow=never", "-c", "protocol.https.allow=never", "-c", "protocol.ext.allow=never"]


def _git_env() -> dict:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_OPTIONAL_LOCKS="0",
               GIT_TERMINAL_PROMPT="0", GIT_PAGER="cat", GIT_NO_LAZY_FETCH="1",
               GIT_NO_REPLACE_OBJECTS="1")   # never fetch; never let "replace" refs swap the history we read   # never fetch missing objects
    return env


def history_gaps(repo: str) -> list[str]:
    """Reasons the local history is NOT the whole history (shallow or partial clone)."""
    def q(*args):
        r = subprocess.run(GIT_HARDENED + ["-C", repo] + list(args), capture_output=True, text=True,
                           env=_git_env(), timeout=60)
        return r.returncode, r.stdout.strip()
    gaps = []
    rc, out = q("rev-parse", "--is-shallow-repository")
    if rc != 0 or out != "false":
        gaps.append(f"{repo}: shallow clone (or could not tell), history may be cut off")
    rc, out = q("config", "--get", "extensions.partialclone")
    if rc not in (0, 1) or out:
        gaps.append(f"{repo}: partial clone (or could not tell), some objects may not be here")
    rc, out = q("config", "--type=bool", "--get-regexp", r"^remote\..*\.promisor$")
    if rc not in (0, 1) or any(line.split()[-1:] == ["true"] for line in out.splitlines()):
        gaps.append(f"{repo}: a promisor remote is set (partial clone), some objects may not be here")
    rc, grafts = q("rev-parse", "--git-path", "info/grafts")
    gp = grafts if os.path.isabs(grafts) else os.path.join(repo, grafts)
    if rc != 0 or os.path.exists(gp):
        gaps.append(f"{repo}: grafts file present (or could not tell), history may be rewritten")
    return gaps


def _name_spellings(name: str) -> list[str]:
    """The forms a key in a file name can take: as stored, and with non-ASCII turned into spaces."""
    return list(dict.fromkeys([name, "".join(c if c.isascii() else " " for c in name)]))


def _unquote(q: str) -> str:
    """Git's C-style quoted name (without the quotes) -> the real name."""
    return q.encode("latin-1", "backslashreplace").decode("unicode_escape").encode("latin-1").decode("utf-8", "replace")


def _patch_path(header: str) -> str:
    """'+++ b/x' or '+++ "b/x\\303\\251"' -> 'x'. /dev/null (a deleted file) -> ''."""
    v = header[4:]
    if v.startswith('"') and v.endswith('"'):
        v = v[1:-1].encode("latin-1", "backslashreplace").decode("unicode_escape").encode("latin-1").decode("utf-8", "replace")
    if v == "/dev/null":
        return ""
    return v[2:] if v.startswith("b/") else v


def history_lines(repo: str):
    """Added lines of every patch AND every commit message. A state machine, not a prefix guess: inside a hunk,
    every '+' line is content (even one that looks like '+++ ...')."""
    import uuid
    mark = "HW-" + uuid.uuid4().hex                 # a commit message can't contain a marker made for this run
    p = subprocess.Popen(GIT_HARDENED + ["-C", repo, "log", "-p", "--all", "--no-color", "--no-show-signature",
                                         "--no-renames", "--root", "--text", "--full-index",
                                         f"--format={mark} %h%n%B%n{mark}-END",
                                         "--no-ext-diff", "--no-textconv"],
                         stdout=subprocess.PIPE, text=True, errors="replace", env=_git_env())
    try:
        commit = path = ""
        state = "header"                                # header | message | hunk
        for raw in p.stdout:
            line = raw.rstrip("\n")
            if line.startswith(mark + " "):
                commit, state, path = line[len(mark) + 1:], "message", ""
            elif state == "message":
                if line == mark + "-END":
                    state = "header"
                elif line:
                    yield {"repo": repo, "commit": commit, "file": "(commit message)"}, line
            elif line.startswith("diff --git "):
                state, path = "header", ""
                raw = line[11:]
                names = re.sub(r'"((?:[^"\\]|\\.)*)"', lambda m: _unquote(m.group(1)), raw)
                spaced = "".join(c if c.isascii() else " " for c in names)
                for text in dict.fromkeys([raw, names, spaced]):          # every spelling of the name, once each
                    yield {"repo": repo, "commit": commit, "file": "(a file name)"}, text
            elif state == "header" and line.startswith("+++ "):
                path = _patch_path(line).split("\t")[0]
                if path:
                    for text in dict.fromkeys([path, "".join(c if c.isascii() else " " for c in path)]):
                        yield {"repo": repo, "commit": commit, "file": "(a file name)"}, text   # a key can hide in a name
            elif line.startswith("@@"):
                state = "hunk"
            elif state == "hunk" and line.startswith("+"):
                yield {"repo": repo, "commit": commit, "file": path}, line[1:]
    finally:
        p.stdout.close()      # also when the caller stops reading early
    p.wait()
    if p.returncode != 0:
        raise RuntimeError(f"git log exited {p.returncode} in {repo}")


def allowed(today: str | None = None) -> dict:
    """Reviewed fingerprints whose review date has not passed. A missing list is empty; a broken one is reported."""
    from datetime import date
    today = today or date.today().isoformat()
    try:
        entries = _read_json(ALLOW)
    except FileNotFoundError:
        return {}
    except (OSError, ValueError) as exc:
        print(f"allowlist {ALLOW} unreadable ({type(exc).__name__}): every finding counts", file=sys.stderr)
        return {}
    out = {}
    for a in entries if isinstance(entries, list) else []:
        if isinstance(a, dict) and a.get("fp") and str(a.get("review", "")) >= today:
            out[a["fp"]] = a
        elif isinstance(a, dict) and a.get("fp"):
            print(f"allowlist entry {a['fp']}: review date passed, it counts again", file=sys.stderr)
    return out


def _write(path: str, data: dict, mode: int) -> None:
    import tempfile
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".tmp-")    # created 0600, unique name
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=1, sort_keys=True)
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise


def main() -> int:
    t0 = time.time()
    try:                                  # an old "complete" must never outlive a run that fails later (Codex review)
        os.unlink(os.path.join(OUT, "summary.json"))
    except FileNotFoundError:
        pass
    live, live_errors = live_fingerprints()
    if not REPOS:
        live_errors = live_errors + ["no repos configured: nothing was searched"]
    allow = allowed()
    found, errors = {}, list(live_errors)
    for r in REPOS:
        if not os.path.isdir(os.path.join(r, ".git")):
            errors.append(f"{r}: no git")
            continue
        try:
            errors += history_gaps(r)      # inside the try: a crash here is INCOMPLETE, never a crash (Daybreak #7)
            for f in scan_text_lines(history_lines(r), live):
                key = (f["repo"], f["file"], f["type"], f["fp"])
                found.setdefault(key, f)          # keep the newest commit (git log is newest first)
        except Exception as exc:
            errors.append(f"{r}: {type(exc).__name__}")
    rows = list(found.values())
    for x in rows:
        x["allowed"] = allow.get(x["fp"], {}).get("reason")
    os.makedirs(OUT, mode=0o755, exist_ok=True)
    _write(os.path.join(OUT, "details.json"), {"generated_at": t0, "repos": REPOS, "errors": errors,
                                                "findings": rows}, 0o600)
    by = {}
    for x in rows:
        by[x["type"]] = by.get(x["type"], 0) + 1
    summary = {"generated_at": t0, "seconds": round(time.time() - t0), "machine": config.CFG.get("machine", "server"),
               "complete": not errors, "errors": len(errors), "findings": len(rows), "by_type": by,
               "live_keys_in_history": len({x["fp"] for x in rows if x["live"]}) if LIVE_SECRET_FILES else None,
               "unreviewed": len([x for x in rows if not x["allowed"]]),
               "live_comparison": "on" if LIVE_SECRET_FILES else "NOT CONFIGURED (live_keys_in_history means nothing)",
               "not_covered": ["repos not listed in settings", "other machines", "key shapes no pattern knows",
                               "keys outside git history (live config files are expected to hold keys)",
                               "changes that exist only inside merge commits",
                               "private keys: found by their header, not matched against live keys"]}
    _write(os.path.join(OUT, "summary.json"), summary, 0o644)
    print(json.dumps({k: summary[k] for k in ("seconds", "complete", "findings", "by_type",
                                               "live_keys_in_history", "live_comparison", "unreviewed")}))
    for e in errors:
        print(f"INCOMPLETE: {e}", file=sys.stderr)
    return 4 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
