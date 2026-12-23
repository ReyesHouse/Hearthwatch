#!/usr/bin/env python3
"""Hearthwatch: PACKAGE WATCH.

What it does (alert-only; run it as its own unprivileged user):
  1. INVENTORY of what actually runs: the running systemd services tell us which Python venvs and Node
     projects are live. Python packages are read from dist-info METADATA files as TEXT (never `pip list`:
     a .pth file in a bad package would execute). Node packages from node_modules/.package-lock.json (what
     is installed) or package-lock.json. Debian/Ubuntu packages from /var/lib/dpkg/status. Nothing that is
     scanned is ever executed or imported.
  2. OSV.dev lookup for PyPI + npm: only package names + versions leave the machine.
     MAL- advisories = malware; GitHub severity CRITICAL/HIGH = high; the rest = other.
  3. `hit NAME [VERSION]`: YES (where) / NO, not in the inventory as of <time> / UNKNOWN.

Not covered (also printed in every report): folders you exclude in settings; OS packages are inventoried
for `hit` but not checked against advisories; attacks nobody has reported yet; other machines.

Commands:
    scan.py scan              inventory + OSV, writes inventory.json + findings.json + report.md
    scan.py inventory         inventory only (no network)
    scan.py hit NAME [VER]    were we hit?
"""
from __future__ import annotations

import glob
import json
import os
import posixpath
import re
import stat
import subprocess
import sys
import time
import urllib.request
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

from hearthwatch import config  # noqa: E402

def _timezone(name: str):
    """UTC needs no timezone database (Windows has none without the tzdata package, found by CI Dec 7 2026)."""
    from datetime import timezone
    if name in ("UTC", "Etc/UTC", "Z"):
        return timezone.utc
    try:
        return ZoneInfo(name)
    except Exception:
        config._fail(f"hearthwatch: timezone {name!r} is not known on this machine (on Windows: pip install tzdata)")


TZ = _timezone(config.CFG.get("timezone", "UTC"))
STATE = Path(os.environ.get("HEARTHWATCH_SCAN_STATE", config.get("scan", "state_dir", "/var/lib/hearthwatch-scan")))
DPKG_STATUS = Path(os.environ.get("HEARTHWATCH_DPKG_STATUS", config.get("scan", "dpkg_status", "/var/lib/dpkg/status")))
MACHINE = config.CFG.get("machine", "server")
OSV = "https://api.osv.dev/v1"
STALE_AFTER = 26 * 3600
# Folders (and services running from them) the scanner must never read.
EXCLUDE = config.any_of(config.get("scan", "exclude", []))
# Node projects that run without a service of their own (spawned by another program): listed by hand.
EXTRA_NODE_ROOTS = config.get("scan", "extra_node_roots", [])
# Private/internal package names that must never be sent to OSV.dev (they are listed as not checked instead).
OSV_SKIP = set(config.get("scan", "osv_skip", []))
# Reports name your paths and packages: private by default (0600 files in a 0700 folder).
REPORT_MODE = int(str(config.get("scan", "report_mode", "600")), 8)
SYSTEM_PY_DIRS = config.get("scan", "system_python_dirs", ["/usr/local/lib/python3*/dist-packages"])
# Folders that are unreadable to the scanner ON PURPOSE (privacy): named in every report, not counted as a gap.
ACCEPTED_UNREADABLE = config.get("scan", "accepted_unreadable", [])
RUNTIME = re.compile(r"(^|/)(python[0-9.]*|node|nodejs|bun|deno|npm|npx|pnpm|yarn|uv|uvx|uvicorn|gunicorn|hypercorn|celery)$")   # a service that runs one of these must be traceable to its packages


# ---------------------------------------------------------------- where things run


def _load_json_file(fh):
    with fh:
        return json.load(fh)

def run(cmd: list[str]) -> str:
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=60, check=False)
    if r.returncode != 0:
        raise RuntimeError(f"{cmd[0]} {cmd[1]} exited {r.returncode}")
    return r.stdout


def running_services(runner=run) -> list[dict]:
    out = runner(["systemctl", "list-units", "--type=service", "--state=running", "--plain", "--no-legend"])
    units = [ln.split()[0] for ln in out.splitlines() if ln.strip()]
    found = []
    for u in units:
        props = runner(["systemctl", "show", u, "-p", "WorkingDirectory,ExecStart,Environment"])
        p = dict(ln.split("=", 1) for ln in props.splitlines() if "=" in ln)
        m = re.search(r"argv\[\]=([^;]*)", p.get("ExecStart", ""))
        argv = m.group(1).split() if m else []
        pp = re.search(r"(?:^|\s)PYTHONPATH=(\S+)", p.get("Environment", ""))
        found.append({"unit": u, "wd": p.get("WorkingDirectory", "").lstrip("!-"), "argv": argv,
                      "pythonpath": [x for x in (pp.group(1).split(":") if pp else []) if x.startswith("/")]})
    return found


def _venv_of(exe: str, exists) -> str | None:
    m = re.match(r"^(/.+)/bin/[^/]+$", exe)
    if m and exists(posixpath.join(m.group(1), "pyvenv.cfg")):   # server paths: always "/"
        return m.group(1)
    return None


def _node_root(start: str, exists) -> str | None:
    d = start
    while d and d not in ("/", "/opt"):
        if exists(posixpath.join(d, "node_modules/.package-lock.json")) or exists(posixpath.join(d, "package-lock.json")):
            return d
        d = posixpath.dirname(d)
    return None


def _accepted(path: str) -> bool:
    return any(path == a or path.startswith(a.rstrip("/") + "/") for a in ACCEPTED_UNREADABLE)


def _node_without_lockfile(start: str) -> str:
    """No lockfile was found above `start`. 'none' = provably no third-party packages; 'accepted' = unreadable on
    purpose; 'gap' = it may have packages we can't see."""
    d = start
    while d and d not in ("/", "/opt"):
        if posixpath.isdir(posixpath.join(d, "node_modules")):
            return "gap"                                   # installed packages, no lockfile to read versions from
        pj = posixpath.join(d, "package.json")
        try:
            if EXCLUDE.search(d):
                break                                      # never read inside a folder the user excluded
            with _open_regular(pj) as fh:
                data = json.load(fh)
            deps = {**(data.get("dependencies") or {}), **(data.get("optionalDependencies") or {})}
            if deps:
                return "gap"                               # packages declared but no lockfile to read versions from
        except FileNotFoundError:
            pass
        except (OSError, ValueError):
            return "accepted" if _accepted(d) else "gap"
        try:
            os.listdir(d)
        except OSError:
            return "accepted" if _accepted(d) else "gap"   # can't even look: can't say NO
        if posixpath.isdir(posixpath.join(d, "node_modules")):
            return "gap"                                   # installed packages but no lockfile to read
        d = posixpath.dirname(d)
    for top in ("/opt/node_modules", "/node_modules"):
        if posixpath.isdir(top):
            return "gap"
    return "none"     # no node_modules anywhere Node would look: only built-ins can load


_NODE_TAKES_VALUE = {"-r", "--require", "--import", "--loader", "--experimental-loader", "-e", "--eval",
                     "-p", "--print", "--env-file", "--title", "--input-type", "-C", "--conditions", "--inspect-port",
                     "--icu-data-dir", "--openssl-config", "--redirect-warnings", "--report-dir", "--report-filename",
                     "--diagnostic-dir", "--dns-result-order", "--unhandled-rejections", "--watch-path", "--cpu-prof-dir",
                     "--cpu-prof-name", "--heap-prof-dir", "--heap-prof-name", "--disable-warning", "--secure-heap",
                     "--tls-cipher-list", "--tls-keylog", "--heapsnapshot-signal", "--localstorage-file"}
_NODE_CODE_VALUE = {"-r", "--require", "--import", "--loader", "--experimental-loader"}


def _node_entry_exists(a: str, wd: str, exists) -> bool:
    base = a if a.startswith("/") else (posixpath.join(wd, a) if wd else "")
    if not base:
        return False
    return any(exists(base + ext) for ext in ("", ".js", ".mjs", ".cjs", "/index.js", "/package.json"))


def _node_args(args: list[str]) -> tuple[list[str], list[str]]:
    """(preloads, plain arguments up to and including the first one that could be the entrypoint).
    Option values we don't know about simply show up as plain arguments; the caller keeps the first that exists."""
    pre, plain, i = [], [], 0
    while i < len(args):
        a = args[i]
        if a == "--":
            plain += args[i + 1:i + 2]
            break
        if "=" in a and a.split("=", 1)[0] in _NODE_CODE_VALUE:
            pre.append(a.split("=", 1)[1])
        elif a in _NODE_TAKES_VALUE:
            if a in _NODE_CODE_VALUE and i + 1 < len(args):
                pre.append(args[i + 1])
            i += 1
        elif not a.startswith("-"):
            plain.append(a)
        i += 1
    return pre, plain


def roots_from_services(services: list[dict], exists=os.path.exists) -> dict:
    py, node, excluded, system_py, ppdirs, unmapped = set(), set(), set(), False, set(), set()
    accepted_units, starts = set(), []
    for s in services:
        paths = [s["wd"]] + s["argv"]
        if any(EXCLUDE.search(x) for x in paths if x) or EXCLUDE.search(s["unit"]):
            excluded.add(s["unit"])
            continue
        exe = s["argv"][0] if s["argv"] else ""
        # PYTHONPATH folders load BEFORE site-packages (a service may read a package from vendor/, not its venv),
        # so they are inventoried too, or "fixed" would say nothing about what really runs.
        ppdirs.update(d for d in s.get("pythonpath", []) if not EXCLUDE.search(d))
        mapped = False
        venv = _venv_of(exe, exists)
        if venv:
            py.add(venv)
            mapped = True
        elif re.match(r"^/usr/bin/python3", exe):
            system_py = True
            mapped = True
        if exe.endswith("/node") or any(a.endswith((".mjs", ".js", ".cjs")) for a in s["argv"][1:]):
            # the entrypoint AND every preload (-r/--require/--import/--loader) load code: each must be traced
            preloads, plain = _node_args(s["argv"][1:])
            real = [a for a in plain if _node_entry_exists(a, s["wd"], exists)]   # every existing plain argument
            entry = real[0] if real else None
            files = preloads + real
            starts = [posixpath.dirname(a) if a.startswith("/") else
                      (posixpath.dirname(posixpath.join(s["wd"], a)) if s["wd"] else "")   # no wd: can't resolve = gap
                      for a in files]
            if plain and not entry:
                cand = [a if a.startswith("/") else posixpath.join(s["wd"], a) for a in plain if a.startswith("/") or s["wd"]]
                if cand and all(_accepted(posixpath.dirname(c)) for c in cand):
                    accepted_units.add(s["unit"])    # inside a folder that is unreadable ON PURPOSE: named, not blind
                else:
                    starts.append("")                 # a script we could not find = we can't say what it loads
            states = []
            for st in starts:
                r = _node_root(st, exists) if st else None
                if r:
                    node.add(r)
                    states.append("root")
                else:
                    states.append(_node_without_lockfile(st) if st else "gap")
            if (starts or s["unit"] in accepted_units) and "gap" not in states:
                mapped = True
                if "accepted" in states:
                    accepted_units.add(s["unit"])
        if not mapped and any(RUNTIME.search(a) for a in s["argv"][:3]):
            unmapped.add(s["unit"])          # runs Python/Node, but its packages could not be traced
    for extra in EXTRA_NODE_ROOTS:
        if EXCLUDE.search(extra) or EXCLUDE.search(os.path.realpath(extra)):
            continue                          # an exclusion wins over a hand-listed root
        if exists(extra):
            node.add(extra)
        else:
            unmapped.add(f"extra_node_roots: {extra} (missing)")
    return {"python_envs": sorted(py), "node_roots": sorted(node), "system_python": system_py,
            "python_paths": sorted(ppdirs), "excluded_units": sorted(excluded),
            "unmapped": sorted(unmapped), "accepted_unreadable_units": sorted(accepted_units)}


# ---------------------------------------------------------------- reading package lists (text only)

READ_GAPS: list[str] = []
READ_GAPS_PRE: list[str] = []  # folders found unreadable while LOOKING for package folders      # package metadata that could not be read this run (makes the inventory incomplete)


def _open_regular(path: str, errors: str = "strict"):
    """Open a text file only if it is a regular file: never wait on a FIFO or device, never follow a final link
    where the OS allows it (Daybreak #6, Dec 22 2026). Raises OSError otherwise."""
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0))
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(f"not a regular file: {path}")
        return os.fdopen(fd, encoding="utf-8", errors=errors)
    except BaseException:
        os.close(fd)
        raise


def _meta(path: str) -> tuple[str, str] | None:
    name = ver = None
    with _open_regular(path, errors="replace") as fh:
        for line in fh:
            if line.startswith("Name:") and name is None:
                name = line[5:].strip()
            elif line.startswith("Version:") and ver is None:
                ver = line[8:].strip()
            elif not line.strip():          # end of the header block
                break
            if name and ver:
                break
    return (name, ver) if name and ver else None


def read_python_dir(site: str) -> list[tuple[str, str]]:
    out, bad, files = [], [], []
    try:
        names = sorted(os.listdir(site))
    except FileNotFoundError:
        return out
    except OSError:
        READ_GAPS.append(site)
        return out
    for name in names:
        d = os.path.join(site, name)
        if name.endswith(".dist-info"):
            files.append(os.path.join(d, "METADATA"))
        elif name.endswith(".egg-info"):
            files.append(os.path.join(d, "PKG-INFO") if os.path.isdir(d) or os.path.islink(d) else d)
    for f in files:
        if _excluded(f) or _excluded(os.path.dirname(f)):
            continue                          # excluded in settings: checked at the read itself (Codex review)
        if os.path.islink(f) or os.path.islink(os.path.dirname(f)):
            bad.append(f)                     # not followed: it could point anywhere
            continue
        try:
            m = _meta(f)
        except OSError:
            m = None
        if m:
            out.append(m)
        else:
            bad.append(f)
    if bad:
        READ_GAPS.extend(bad)
    return out


def _excluded(path: str) -> bool:
    return bool(EXCLUDE.search(path) or EXCLUDE.search(os.path.realpath(path)))


def _base_site_dirs(venv: str):
    """Package folders of the base Python named by pyvenv.cfg `home` (its bin folder). None = no home line."""
    try:
        with _open_regular(os.path.join(venv, "pyvenv.cfg"), errors="replace") as fh:
            m = re.search(r"(?im)^\s*home\s*=\s*(.+?)\s*$", fh.read(65536))
    except OSError:
        return None
    if not m:
        return None
    prefix = os.path.dirname(m.group(1).rstrip("/\\"))
    hits = []
    for pat in ("lib/python3*/site-packages", "lib/python3*/dist-packages", "local/lib/python3*/dist-packages",
                "Lib/site-packages"):
        h, gaps = _glob_noting(os.path.join(prefix, pat))
        hits += h
        READ_GAPS_PRE.extend(gaps)
    return hits


def _inherits_system(venv: str) -> bool:
    """pyvenv.cfg include-system-site-packages = true: the venv also imports the system Python's packages, so those
    must be read too (Daybreak #2, Dec 22 2026). Unreadable cfg = a gap, and the system folders are read anyway."""
    cfg = os.path.join(venv, "pyvenv.cfg")
    try:
        with _open_regular(cfg, errors="replace") as fh:
            text = fh.read(65536)
    except FileNotFoundError:
        return False
    except OSError:
        READ_GAPS_PRE.append(cfg + " (could not read)")
        return True
    return bool(re.search(r"(?im)^\s*include-system-site-packages\s*=\s*true\s*$", text))


def read_python_env(venv: str) -> list[tuple[str, str]]:
    out = []
    sites, gaps = _glob_noting(venv.rstrip("/") + "/lib/python*/site-packages")
    READ_GAPS.extend(gaps)                       # a folder inside the venv we could not open = can't say NO
    for site in sites:
        if _excluded(site):
            continue                                   # excluded in settings: never read (Codex review)
        out += read_python_dir(site)
    return out


def read_node_root(root: str) -> tuple[list[tuple[str, str]], str]:
    for rel in ("node_modules/.package-lock.json", "package-lock.json"):
        f = os.path.join(root, rel)
        if _excluded(f) or _excluded(os.path.dirname(f)):
            continue                              # excluded in settings: never read (Codex review)
        if os.path.islink(f):
            READ_GAPS.append(f + " (lockfile is a link, not followed)")
            return [], ""
        if os.path.exists(f):
            break
    else:
        return [], ""
    data = _load_json_file(_open_regular(f))
    out = []
    pk = data.get("packages")
    if isinstance(pk, dict):                                   # lockfile v2 / v3
        for key, v in pk.items():
            if "node_modules/" not in key or v.get("link") or not v.get("version"):
                continue
            out.append((key.rsplit("node_modules/", 1)[1], v["version"]))
    else:                                                       # lockfile v1
        def walk(deps):
            for n, v in (deps or {}).items():
                if v.get("version"):
                    out.append((n, v["version"]))
                walk(v.get("dependencies"))
        walk(data.get("dependencies"))
    return out, rel


def read_dpkg(path: Path | None = None) -> list[tuple[str, str]]:
    out = []
    with _open_regular(str(path or DPKG_STATUS), errors="replace") as fh:     # never wait on a FIFO (Codex review)
        text = fh.read()
    for para in text.split("\n\n"):
        f = dict(re.findall(r"^(Package|Version|Status): (.*)$", para, re.M))
        if f.get("Package") and f.get("Version") and "install ok installed" in f.get("Status", ""):
            out.append((f["Package"], f["Version"]))
    return out


def _glob_noting(pattern: str) -> tuple[list[str], list[str]]:
    """Like glob.glob, but every folder it could not open on the way is returned too (glob skips them silently)."""
    import fnmatch
    parts = pattern.strip("/").split("/")
    paths, gaps = ["/"], []
    for part in parts:
        nxt = []
        for base in paths:
            if any(ch in part for ch in "*?["):
                try:
                    names = os.listdir(base)
                except FileNotFoundError:
                    continue
                except OSError:
                    gaps.append(base)
                    continue
                nxt += [os.path.join(base, n) for n in sorted(names) if fnmatch.fnmatchcase(n, part)]
            else:
                p = os.path.join(base, part)
                if os.path.lexists(p):
                    nxt.append(p)
                elif not os.access(base, os.X_OK):
                    gaps.append(base)
        paths = nxt
    out = []
    for p in paths:
        try:
            st = os.stat(p)
        except FileNotFoundError:
            continue
        except OSError:
            gaps.append(p)                      # listed but can't be looked at: can't say NO about it
            continue
        if stat.S_ISDIR(st.st_mode):
            if not os.access(p, os.R_OK | os.X_OK):
                gaps.append(p)
            out.append(p)
    return out, gaps


def build_inventory(roots: dict, now: float) -> dict:
    pkgs: dict = {"PyPI": {}, "npm": {}, "Ubuntu": {}}
    sources, complete = [], True

    def add(eco, items, where):
        for n, v in items:
            pkgs[eco].setdefault(n, {}).setdefault(v, [])
            if where not in pkgs[eco][n][v]:
                pkgs[eco][n][v].append(where)

    envs = [v for v in roots["python_envs"] if not _excluded(v)]     # excluded = never read (Daybreak #3)
    jobs = [("PyPI", v, (lambda v=v: read_python_env(v))) for v in envs]
    may_be_empty = set()
    READ_GAPS_PRE.clear()
    inherit = [v for v in envs if _inherits_system(v)]
    if roots["system_python"] or inherit:
        found = []
        for v in inherit:                              # the base Python the venv names in pyvenv.cfg (Codex review)
            hits = _base_site_dirs(v)
            if hits is not None and not hits:
                READ_GAPS_PRE.append(v + " (its base Python's packages were not found)")
            found += hits or []
        for pat in SYSTEM_PY_DIRS:
            hits, gaps = _glob_noting(pat)
            found += hits
            READ_GAPS_PRE.extend(gaps)                 # a folder we could not open on the way = can't say NO
        for d in dict.fromkeys(found):
            if _excluded(d):
                continue                               # excluded in settings: never read (Daybreak #3)
            jobs.append(("PyPI", d, (lambda d=d: read_python_dir(d))))
            may_be_empty.add(d)
    def _can_list(d):
        try:
            os.listdir(d)
            return True
        except PermissionError:
            return False
        except OSError:
            return True          # missing: nothing to read, read_python_dir finds nothing
    unreadable_pp = [d for d in roots.get("python_paths", []) if not os.access(d, os.R_OK | os.X_OK) and not _can_list(d)]
    if [d for d in unreadable_pp if d not in ACCEPTED_UNREADABLE] or roots.get("unmapped"):
        complete = False                 # can't see it = can't say NO about it
    readable_pp = [d for d in roots.get("python_paths", []) if d not in unreadable_pp]
    jobs += [("PyPI", d, (lambda d=d: read_python_dir(d))) for d in readable_pp]
    may_be_empty.update(readable_pp)                           # a readable PYTHONPATH folder may hold no packages
    jobs += [("npm", r, (lambda r=r: read_node_root(r)[0])) for r in roots["node_roots"] if not _excluded(r)]
    jobs.append(("Ubuntu", str(DPKG_STATUS), lambda: read_dpkg()))
    READ_GAPS.clear()
    READ_GAPS.extend(READ_GAPS_PRE)
    for eco, where, fn in jobs:
        try:
            items = fn()
            add(eco, items, where)
            sources.append({"ecosystem": eco, "path": where, "count": len(items)})
            if not items and where in may_be_empty:
                sources[-1]["note"] = "empty"
            elif not items:
                complete = False
                sources[-1]["note"] = "nothing readable here"
        except Exception as exc:                         # unreadable = INCOMPLETE, never silent
            complete = False
            sources.append({"ecosystem": eco, "path": where, "count": 0, "error": type(exc).__name__})
    if READ_GAPS:
        complete = False
    return {"machine": MACHINE, "generated_at": now, "complete": complete, "sources": sources,
            "unreadable_metadata": sorted(READ_GAPS)[:50],
            "excluded_units": roots["excluded_units"],
            "unreadable_python_paths": unreadable_pp, "unmapped": roots.get("unmapped", []),
            "not_covered": [f"{u}: runs Python/Node but its packages could not be traced" for u in roots.get("unmapped", [])] + [f"{u}: its folder is unreadable to the scanner on purpose (settings)" for u in roots.get("accepted_unreadable_units", [])] + [f"{d}: folder the scanner may not read" for d in unreadable_pp] + [x for x in [("services excluded in settings: " + ", ".join(roots["excluded_units"])) if roots["excluded_units"] else None,
                                        "OS packages (dpkg): inventoried, not yet checked against advisories",
                                        "attacks nobody has reported yet", "other machines"] if x],
            "packages": pkgs}


# ---------------------------------------------------------------- OSV

def _post(url: str, body: dict, timeout=60) -> dict:
    req = urllib.request.Request(url, data=json.dumps(body).encode(), headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.load(r)


def _get(url: str, timeout=30) -> dict:
    with urllib.request.urlopen(url, timeout=timeout) as r:
        return json.load(r)


def level_of(vuln: dict) -> str:
    ids = [vuln.get("id", "")] + list(vuln.get("aliases") or [])
    if any(i.startswith("MAL-") for i in ids):
        return "malware"
    if vuln.get("_unfetched"):
        return "unknown"                       # we could not read it: never graded as "lesser"
    sev = str((vuln.get("database_specific") or {}).get("severity", "")).upper()
    if sev in ("CRITICAL", "HIGH"):
        return "high"
    if sev in ("MODERATE", "MEDIUM", "LOW"):
        return "other"
    return "unknown"                           # no severity label we can read: say so, don't guess low


COORD_NAME = re.compile(r"^[A-Za-z0-9@][A-Za-z0-9@/._+-]{0,213}$")
COORD_VER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+!~-]{0,79}$")


def osv_findings(inv: dict, post=_post, get=_get, batch=500) -> tuple[list[dict], int]:
    allq = [(eco, n, v) for eco in ("PyPI", "npm") for n, vs in inv["packages"][eco].items() for v in vs]
    skip = {_pypi_norm(n) for n in OSV_SKIP} | {n.lower() for n in OSV_SKIP}
    def private(e, n):
        return (_pypi_norm(n) if e == "PyPI" else n.lower()) in skip
    queries = [q for q in allq if COORD_NAME.match(q[1]) and COORD_VER.match(q[2]) and not private(q[0], q[1])]
    inv["osv_not_sent"] = sorted(f"{e} {_clean(n, 80)} {_clean(v, 40)}" for e, n, v in set(allq) - set(queries))
    hits: dict[tuple, set] = {}
    for i in range(0, len(queries), batch):
        chunk = queries[i:i + batch]
        body = {"queries": [{"package": {"name": n, "ecosystem": e}, "version": v} for e, n, v in chunk]}
        res = post(f"{OSV}/querybatch", body).get("results", [])
        if len(res) != len(chunk):             # a short answer would make the missing packages look clean
            raise RuntimeError(f"OSV answered {len(res)} of {len(chunk)} queries")
        for q, r in zip(chunk, res):
            ids = {x["id"] for x in r.get("vulns", [])}
            token = r.get("next_page_token")
            while token:                                     # pagination
                more = post(f"{OSV}/querybatch", {"queries": [{"package": {"name": q[1], "ecosystem": q[0]},
                                                                "version": q[2], "page_token": token}]})["results"]
                if len(more) != 1:
                    raise RuntimeError(f"OSV answered a page with {len(more)} results")
                more = more[0]
                ids |= {x["id"] for x in more.get("vulns", [])}
                token = more.get("next_page_token")
            if ids:
                hits[q] = ids
    details: dict[str, dict] = {}
    for vid in sorted({i for s in hits.values() for i in s}):
        try:
            details[vid] = get(f"{OSV}/vulns/{vid}")
        except Exception:
            details[vid] = {"id": vid, "summary": "(details not fetched)", "_unfetched": True}
    findings = []
    for (eco, n, v), ids in sorted(hits.items()):
        for vid in sorted(ids):
            d = details[vid]
            fixed = sorted({ev["fixed"] for a in d.get("affected", [])
                            if (a.get("package") or {}).get("name", "").lower() == n.lower()
                            for rg in a.get("ranges", []) for ev in rg.get("events", []) if "fixed" in ev})
            findings.append({"ecosystem": eco, "name": n, "version": v, "id": vid, "level": level_of(d),
                             "fixed_in": fixed[:3],
                             "summary": (d.get("summary") or d.get("details") or "")[:120].replace("\n", " "),
                             "where": inv["packages"][eco][n][v]})
    return findings, len(queries)


# ---------------------------------------------------------------- were we hit?

def stamp(t: float) -> str:
    return datetime.fromtimestamp(t, TZ).strftime("%d %b %Y %H:%M")


def _pypi_norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


_PRE = {"alpha": "a", "a": "a", "beta": "b", "b": "b", "preview": "rc", "pre": "rc", "c": "rc", "rc": "rc"}


def _pep440(v: str):
    """Normalized PEP 440 form for equality: 1.0-RC1 == 1.0rc1, 1.0.0 == 1, 1.0-1 == 1.0.post1, v1 == 1."""
    v = v.strip().lower()
    v = v[1:] if v.startswith("v") else v
    v = v.split("+")[0]
    epoch = 0
    me = re.match(r"^(\d+)!", v)
    if me:
        epoch, v = int(me.group(1)), v[me.end():]
    m = re.match(r"^(\d+(?:\.\d+)*)(.*)$", v)
    if not m:
        return ("raw", v)
    release = [int(x) for x in m.group(1).split(".")]
    while len(release) > 1 and release[-1] == 0:
        release.pop()
    rest = m.group(2)
    pre = post = dev = None
    mm = re.match(r"^[._-]?(alpha|beta|preview|pre|rc|a|b|c)[._-]?(\d*)", rest)
    if mm:
        pre = (_PRE[mm.group(1)], int(mm.group(2) or 0))
        rest = rest[mm.end():]
    mm = re.match(r"^(?:[._-]?(?:post|rev|r)[._-]?(\d*)|-(\d+))", rest)
    if mm:
        post = int(mm.group(1) or mm.group(2) or 0)
        rest = rest[mm.end():]
    mm = re.match(r"^[._-]?dev[._-]?(\d*)", rest)
    if mm:
        dev = int(mm.group(1) or 0)
        rest = rest[mm.end():]
    return (epoch, tuple(release), pre, post, dev, rest)


def _ver_eq(eco: str, a: str, b: str) -> bool:
    if eco != "PyPI":
        return a == b
    return _pep440(a) == _pep440(b)


def _clean(s: str, n: int = 200) -> str:
    """Package names and paths come from files on disk: no control characters reach a terminal or a report."""
    table = {"`": "'", "<": "\u2039", ">": "\u203a", "&": "+", "|": "/", "*": "+", "[": "(", "]": ")"}
    return "".join(table.get(c, c) if c.isprintable() else "?" for c in str(s))[:n]


def hit(inv: dict | None, name: str, version: str | None, now: float) -> str:
    if not inv:
        return f"UNKNOWN: no {MACHINE} inventory exists yet."
    age = now - inv["generated_at"]
    found = []
    for eco, pk in inv["packages"].items():
        for n, vs in pk.items():
            same = _pypi_norm(n) == _pypi_norm(name) if eco == "PyPI" else n.lower() == name.lower()
            if same:
                for v, where in vs.items():
                    if version is None or _ver_eq(eco, v, version):
                        found.append(_clean(f"{eco} {n} {v} in {', '.join(where)}", 600))
    if found:
        return f"YES, in the {MACHINE} inventory as of {stamp(inv['generated_at'])}: " + "; ".join(found)
    if age > STALE_AFTER or not inv.get("complete"):
        why = "is older than 26 hours" if age > STALE_AFTER else "could not read every place"
        return f"UNKNOWN: not found, but the {MACHINE} inventory {why} (as of {stamp(inv['generated_at'])})."
    what = _clean(f"{name} {version}" if version else name)
    return f"NO, {what} is not in the {MACHINE} inventory as of {stamp(inv['generated_at'])}."


def _vt(v: str) -> tuple:
    return tuple(int(x) for x in re.findall(r"\d+", v)[:4])


def downgrades(prev: dict | None, inv: dict) -> list[dict]:
    """Same package, same place, LOWER version than the last scan (a sync quietly undoing a fix)."""
    if not prev:
        return []
    out = []
    for eco, pk in inv["packages"].items():
        for name, vs in pk.items():
            for v, wheres in vs.items():
                for w in wheres:
                    before = prev["packages"].get(eco, {}).get(name, {})
                    if w in before.get(v, []):
                        continue                       # this version was already here, at this place
                    olds = [ov for ov, ows in before.items() if w in ows]
                    for ov in olds:
                        if ov != v and _vt(ov) > _vt(v):
                            out.append({"ecosystem": eco, "name": name, "where": w, "old": ov, "new": v})
    return out


# ---------------------------------------------------------------- report

def render_report(inv: dict, out: dict) -> str:
    """Plain report. Names the machine and what it does NOT cover."""
    groups: dict = {}
    for f in out["findings"]:
        g = groups.setdefault((f["ecosystem"], f["name"], f["version"]),
                              {"levels": {}, "fixed": set(), "where": f["where"], "worst": ""})
        g["levels"][f["level"]] = g["levels"].get(f["level"], 0) + 1
        g["fixed"].update(f.get("fixed_in", []))
    rank = {"malware": 0, "high": 1, "unknown": 2, "other": 3}
    for g in groups.values():
        g["worst"] = min(g["levels"], key=lambda k: rank[k])
    lines = [f"# Package watch report: {MACHINE}, {stamp(out['generated_at'])}", "",
             (f"ADVISORY CHECK {out['advisory_status'].upper()}: this report is NOT a clean bill. " if out.get("advisory_status", "ok") != "ok" else "") +
             f"Inventory complete: {'yes' if inv['complete'] else 'NO (see sources)'}; "
             f"{out['queried']} Python/Node package versions checked against OSV.dev.",
             f"Malware: {sum(1 for g in groups.values() if g['worst'] == 'malware')} packages. "
             f"Serious known holes (high/critical): {sum(1 for g in groups.values() if g['worst'] == 'high')} packages. "
             f"Severity unknown: {sum(1 for g in groups.values() if g['worst'] == 'unknown')} packages. "
             f"Lesser: {sum(1 for g in groups.values() if g['worst'] == 'other')} packages.", ""]
    downs = out.get("downgrades") or []
    lines.append(f"## WENT BACKWARDS since the last scan ({len(downs)})")
    lines += [f"- {_clean(d['ecosystem'])} {_clean(d['name'])}: {_clean(d['old'])} -> {_clean(d['new'])} in {_clean(d['where'], 300)}"
              for d in downs]
    lines.append("")
    for title, lvl in (("MALWARE", "malware"), ("HIGH / CRITICAL", "high"), ("Severity unknown (could not be read or not labeled)", "unknown"),
                       ("Lesser", "other")):
        rows = sorted((k for k, g in groups.items() if g["worst"] == lvl), key=lambda k: (k[0], k[1].lower()))
        lines.append(f"## {title} ({len(rows)})")
        for k in rows:
            g = groups[k]
            fx = ", ".join(sorted(g["fixed"], key=_vt)[-2:]) or "no fix listed"
            cnt = ", ".join(f"{n} {lv}" for lv, n in sorted(g["levels"].items(), key=lambda x: rank[x[0]]))
            lines.append(_clean(f"- {k[0]} {k[1]} {k[2]}: {cnt}; fixed in {fx}; in {', '.join(g['where'])}", 1000))
        lines.append("")
    lines.append("## Not covered")
    lines += [_clean(f"- {x}", 600) for x in inv["not_covered"]]
    if inv["excluded_units"]:
        lines.append(_clean(f"- left out on purpose: {', '.join(inv['excluded_units'])}", 600))
    lines.append("")
    lines.append("This report only lists KNOWN problems. GREEN is never a promise that nothing is wrong.")
    return chr(10).join(lines) + chr(10)


# ---------------------------------------------------------------- io

def _write_text(path: Path, text: str, mode: int | None = None) -> None:
    """Unique temp file created 0600 in the same folder, then renamed: no fixed .tmp name to race or pre-plant."""
    import tempfile
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".tmp-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.chmod(tmp, REPORT_MODE if mode is None else mode)
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise


def _atomic(path: Path, data: dict) -> None:
    _write_text(path, json.dumps(data, indent=1, sort_keys=True) + "\n")


def main(argv: list[str]) -> int:
    now = time.time()
    if argv[:1] == ["hit"] and len(argv) in (2, 3):
        try:
            inv = json.loads((STATE / "inventory.json").read_text(encoding="utf-8"))
        except FileNotFoundError:
            inv = None
        print(hit(inv, argv[1], argv[2] if len(argv) == 3 else None, now))
        return 0
    if argv[:1] in (["scan"], ["inventory"]):
        STATE.mkdir(parents=True, exist_ok=True, mode=0o700)
        roots = roots_from_services(running_services())
        inv = build_inventory(roots, now)
        try:
            prev = json.loads((STATE / "inventory.json").read_text(encoding="utf-8"))
        except (FileNotFoundError, ValueError):
            prev = None
        counts = {e: sum(len(v) for v in p.values()) for e, p in inv["packages"].items()}
        print(f"inventory: {counts}, complete={inv['complete']}, excluded={len(inv['excluded_units'])} units")
        if argv[0] == "inventory":
            # never leave an older advisory result looking like it belongs to this inventory
            _atomic(STATE / "inventory.json", inv)
            stub = {"machine": MACHINE, "generated_at": now, "inventory_at": now, "inventory_complete": False,
                    "advisory_status": "not run (inventory only)", "queried": 0, "findings": [], "downgrades": []}
            _atomic(STATE / "findings.json", stub)
            _write_text(STATE / "report.md", render_report(inv, stub))
            return 0
        # one generation: inventory, findings and report are written together, after the advisory check
        try:
            findings, asked = osv_findings(inv)
            status = "ok"
        except Exception as exc:                  # never leave an old "0 problems" beside a new inventory
            findings, asked, status = [], 0, f"failed: {type(exc).__name__}"
        out = {"machine": MACHINE, "generated_at": now, "inventory_at": inv["generated_at"],
               "inventory_complete": inv["complete"] and status == "ok" and not inv.get("osv_not_sent"),
               "advisory_status": status, "osv_not_sent": inv.get("osv_not_sent", []),
               "queried": asked, "findings": findings, "downgrades": downgrades(prev, inv)}
        _atomic(STATE / "inventory.json", inv)
        _atomic(STATE / "findings.json", out)
        _write_text(STATE / "report.md", render_report(inv, out))
        if status != "ok":
            print(f"ADVISORY CHECK {status}: findings.json says so (not clean)", file=sys.stderr)
            return 3
        by = {}
        for f in findings:
            by[f["level"]] = by.get(f["level"], 0) + 1
        print(f"osv: {asked} package versions asked, findings by level: {by}")
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
