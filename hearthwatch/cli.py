"""Command-line entry points created by `pip install hearthwatch`:

    hearthwatch-check <https link or folder>   check before you install (check_repo)
    hearthwatch-keys                           did a live key leak into git history (keys)
    hearthwatch-scan scan | hit <name> [version]   Linux server package watch (scan)

Run these from OUTSIDE the folder you are checking. An installed command does not run Python in isolated
mode: a PYTHONPATH that holds "." or an empty entry puts the current folder on the import path, and on
Windows Command Prompt a program in the current folder with the same name starts before the real one.
To check a folder while standing in it, use `python3 -I hw_check.py` from a Hearthwatch checkout.
"""
import sys


def _version_asked() -> bool:
    if sys.argv[1:] == ["--version"]:
        from hearthwatch import __version__
        print(f"hearthwatch {__version__}")
        return True
    return False


def check() -> None:
    if _version_asked():
        return
    try:
        from hearthwatch.check_repo import main
    except SystemExit as exc:                     # the settings file could not be read (message already on stderr)
        if "--json" in sys.argv[1:]:
            import json
            from hearthwatch import __version__
            print(json.dumps({"schema": 1, "tool": "hearthwatch", "version": __version__, "target": "",
                              "verdict": "ERROR", "exit": 3, "reason": "settings could not be read"}, sort_keys=True))
        raise SystemExit(3) from exc
    sys.exit(main(sys.argv[1:]))


def keys() -> None:
    if _version_asked():
        return
    from hearthwatch.keys import main
    sys.exit(main())


def scan() -> None:
    if _version_asked():
        return
    from hearthwatch.scan import main
    sys.exit(main(sys.argv[1:]))
