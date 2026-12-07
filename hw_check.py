"""Launcher for check_repo that is safe to run from ANY folder, including the untrusted one being checked.

Run it with Python's isolated mode:  python3 -I /path/to/Hearthwatch/hw_check.py <https link or folder>
-I keeps the current folder, PYTHONPATH and user site-packages off the import path, so a planted module in
the checked repo (tempfile.py, re.py, a fake hearthwatch/ folder) can never be imported in place of ours.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))

if __name__ == "__main__":
    from hearthwatch.cli import check      # settings errors become JSON with --json, like the installed command
    sys.argv[0] = "hw_check.py"
    check()
