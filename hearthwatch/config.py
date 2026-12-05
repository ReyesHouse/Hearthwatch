"""Settings for Hearthwatch. One JSON file, every key optional.

Path: $HEARTHWATCH_CONFIG, else /etc/hearthwatch/config.json. A missing file means all defaults.
An unreadable or broken file stops the tool with a clear error: a guard must never silently run on
settings it could not read. See config.example.json for every key.
"""
from __future__ import annotations

import json
import os
import re
import sys

PATH = os.environ.get("HEARTHWATCH_CONFIG", "/etc/hearthwatch/config.json")
NEVER = re.compile(r"(?!x)x")          # a pattern that matches nothing


def load(path: str | None = None) -> dict:
    p = path or PATH
    try:
        with open(p, encoding="utf-8") as fh:
            data = json.load(fh)
    except FileNotFoundError:
        return {}
    except (OSError, ValueError) as exc:
        sys.exit(f"hearthwatch: cannot read settings {p}: {type(exc).__name__}: {exc}")
    if not isinstance(data, dict):
        sys.exit(f"hearthwatch: settings {p} must be a JSON object")
    return data


CFG = load()


def get(section: str, key: str, default):
    return (CFG.get(section) or {}).get(key, default)


def any_of(patterns: list[str]) -> re.Pattern:
    """One regex that matches if any of the patterns matches; matches nothing for an empty list."""
    return re.compile("|".join(f"(?:{p})" for p in patterns)) if patterns else NEVER
