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
    from hearthwatch.check_repo import main
    sys.exit(main(sys.argv[1:]))


def keys() -> None:
    from hearthwatch.keys import main
    sys.exit(main())


def scan() -> None:
    from hearthwatch.scan import main
    sys.exit(main(sys.argv[1:]))
