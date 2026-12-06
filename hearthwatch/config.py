"""Settings for Hearthwatch. One JSON file, every key optional.

Path: $HEARTHWATCH_CONFIG, else settings_dir()/config.json: /etc/hearthwatch on a server set up for it,
otherwise your own user folder. A missing file means all defaults.
An unreadable or broken file stops the tool with a clear error: a guard must never silently run on
settings it could not read. See config.example.json for every key.
"""
from __future__ import annotations

import json
import os
import re
import sys


def _fail(msg: str):
    """Settings problems exit 3 (ERROR = did not run, stop), never 1, which check_repo uses for YELLOW."""
    print(msg, file=sys.stderr)
    raise SystemExit(3)

def _user_dir(kind: str) -> str:
    """This user's own folder. Never a guess: no reliable user folder = stop, never fall back to the current
    folder or the root of a drive (any account can create folders at the root of C:)."""
    if os.name == "nt":
        base = os.environ.get("APPDATA" if kind == "config" else "LOCALAPPDATA", "")
    elif sys.platform == "darwin":
        home = os.path.expanduser("~")
        base = os.path.join(home, "Library", "Application Support") if home.startswith("/") and home != "/" else ""
    else:
        home = os.path.expanduser("~")
        xdg = os.environ.get("XDG_CONFIG_HOME" if kind == "config" else "XDG_STATE_HOME", "")
        dflt = os.path.join(home, ".config" if kind == "config" else os.path.join(".local", "state"))
        base = xdg if os.path.isabs(xdg) else (dflt if home.startswith("/") and home != "/" else "")
    if not base or not os.path.isabs(base) or (os.name == "nt" and not os.path.splitdrive(base)[0]):
        _fail("hearthwatch: cannot find your user folder (APPDATA / LOCALAPPDATA / HOME). Set them, or set "
                 "HEARTHWATCH_CONFIG plus the allowlist / out_dir settings")
    return os.path.join(base, "Hearthwatch" if os.name == "nt" or sys.platform == "darwin" else "hearthwatch")


def settings_dir() -> str:
    """/etc/hearthwatch when a server setup created it (only root can), else this user's own folder.
    On Windows always the user's %APPDATA%: C:/etc could be made by any account."""
    if os.name != "nt" and os.path.isdir("/etc/hearthwatch"):
        return "/etc/hearthwatch"
    return _user_dir("config")


def state_dir(name: str) -> str:
    """Private reports: /var/lib/<name> when the server setup created it and we can write there, else this
    user's own folder (a Mac or Linux laptop, Windows)."""
    srv = f"/var/lib/{name}"
    if os.name != "nt" and os.path.isdir(srv) and os.access(srv, os.W_OK):
        return srv
    return os.path.join(_user_dir("state"), name)


PATH = os.environ.get("HEARTHWATCH_CONFIG") or os.path.join(settings_dir(), "config.json")   # lazy: default only if unset
NEVER = re.compile(r"(?!x)x")          # a pattern that matches nothing


def load(path: str | None = None) -> dict:
    p = path or PATH
    try:
        with open(p, encoding="utf-8") as fh:
            data = json.load(fh)
    except FileNotFoundError:
        return {}
    except (OSError, ValueError) as exc:
        _fail(f"hearthwatch: cannot read settings {p}: {type(exc).__name__}: {exc}")
    if not isinstance(data, dict):
        _fail(f"hearthwatch: settings {p} must be a JSON object")
    return data


CFG = load()


def get(section: str, key: str, default):
    return (CFG.get(section) or {}).get(key, default)


def get_or(section: str, key: str, make_default):
    """Like get(), but the default is only worked out when the setting is absent (a user folder lookup
    must not stop someone who set the path themselves)."""
    sec = CFG.get(section) or {}
    return sec[key] if key in sec else make_default()


def any_of(patterns: list[str]) -> re.Pattern:
    """One regex that matches if any of the patterns matches; matches nothing for an empty list."""
    return re.compile("|".join(f"(?:{p})" for p in patterns)) if patterns else NEVER
