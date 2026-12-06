"""Launcher for check_repo that is safe to run from ANY folder, including the untrusted one being checked.

Run it with Python's isolated mode:  python3 -I /path/to/Hearthwatch/hw_check.py <https link or folder>
-I keeps the current folder, PYTHONPATH and user site-packages off the import path, so a planted module in
the checked repo (tempfile.py, re.py, a fake hearthwatch/ folder) can never be imported in place of ours.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))
from hearthwatch.check_repo import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
