<p align="center"><img src="docs/banner.jpg" alt="A warm room on a stormy night: a small server with a green light on the desk, a lighthouse beam through the rainy window" width="100%"></p>

<p align="center"><a href="https://github.com/ReyesHouse/Hearthwatch/actions/workflows/ci.yml"><img src="https://github.com/ReyesHouse/Hearthwatch/actions/workflows/ci.yml/badge.svg?branch=main" alt="tests on Linux, Windows and macOS"></a></p>

# Hearthwatch

Hearthwatch checks code before you install it, looks for keys you still use in git history, and (on a Linux
server) watches the packages you run for known malware and serious holes. It has extra checks for hidden
instructions aimed at AI coding agents. You decide what to do with each finding: it **only reports**, and
never blocks, deletes or "fixes" anything. Small, readable, standard-library Python.

Three tools that work on their own:

| Tool | Answers | Windows | macOS | Linux |
|---|---|:-:|:-:|:-:|
| `check_repo` | *What should I inspect before installing this repo?* | ✅ | ✅ | ✅ |
| `keys` | *Did a key I'm using right now leak into git history?* | ✅ | ✅ | ✅ |
| `scan` | *Was a reported package version on my server at the last scan? Is anything I run badly vulnerable?* | — | — | ✅ |

`check_repo` and `keys` run on your own computer, whatever it is. `scan` reads a Linux server's running
services and package list, so it is for Linux servers only. All three need Python 3.10+ and `git`.

Using an AI coding agent? Hearthwatch plugs into **Claude Code, Codex and Gemini** so the agent checks before
it installs. See **Use it from your coding AI** below.

## Quickstart (five minutes)

**Before you start:** Python 3.10 or newer, and `git`. Check with `python3 --version` and `git --version`
(on Windows: `py -3 --version`).

**1. Install**

```sh
pip install hearthwatch          # Windows: py -3 -I -m pip install hearthwatch (not --user: -I ignores user installs)
hearthwatch-check --version      # should print: hearthwatch 0.5.1 (or newer)
```

No other packages come with it: Hearthwatch uses only Python's standard library.

**2. Check a repo you know is fine.** Hearthwatch copies the repo's latest snapshot into a temporary folder without
unpacking it, reads the files straight out of git, then deletes the temporary folder. Nothing lands in your
own folders, and nothing from the repo runs:

```sh
hearthwatch-check https://github.com/sindresorhus/is
```

**3. Read the result.** You should see something like this:

```
GREEN: https://github.com/sindresorhus/is  (no findings that triggered a higher verdict. Review the findings and skipped files below. Not a safety guarantee)
  checked: 18 of 19 files read, nothing run; binary files are checked by type, not content
  LOW      install-hook           package.json:25  npm 'prepare' runs on install
  (repo text hidden: it is untrusted and may be aimed at an AI. A person can add --show-text.)
  not read: 1 (CLAUDE.md: symlink (not followed))
  GREEN means no KNOWN trick was found, never a promise. RED = stop and have a person look.
```

- **Line 1, the verdict:** what you may conclude. GREEN means none of Hearthwatch's checks found a known
  trick. It is **not** a promise the code is safe. When a GREEN still has findings or unread files (like this
  one), line 1 says so and asks you to read them.
- **Line 2, what was checked:** how many files were read. Nothing was run.
- **Findings:** each one names a file and line, so you can look for yourself. LOW and MEDIUM are often normal
  (this one: an install script). The repo's own text is hidden by default, because an AI agent may be reading
  this output and repo text can be written to trick it; add `--show-text` to see the line yourself. That note
  appears on most results with findings, even for a fine repo.
- **`not read`:** anything Hearthwatch did not look at. A link to another file (a symlink, like `CLAUDE.md`
  here) is listed but never followed, and doesn't change the verdict. **Anything else** in this list makes
  the verdict INCOMPLETE, never GREEN.

| Verdict | What it lets you conclude |
|---|---|
| GREEN | no known tricks found by these checks. Not a safety guarantee. With findings or unread files: no findings that triggered a higher verdict, so review them |
| YELLOW | worth a look: read the findings before you install |
| RED | stop: have a person look before you install |
| INCOMPLETE | some files could not be read: treat it like RED until a person checks them |

**4. See it catch something (optional).** Hearthwatch's own repo is full of test examples of the tricks it
looks for, so it comes back **RED** on purpose:

```sh
hearthwatch-check https://github.com/ReyesHouse/Hearthwatch
```

**Then use it for real:** before you install anything new, run `hearthwatch-check <link or folder>` on it.
For a folder already on your computer, run the command from **outside** that folder
(`hearthwatch-check C:\Downloads\some-repo`, not `cd some-repo` first): a planted file inside it could
otherwise run before the check does.

**No pip? Run the wheel directly** (a locked-down sandbox, for example). Three steps, so a failure tells you
which one broke. The wheel is a zip file Python can run from; nothing is installed:

```sh
# 1. fetch the latest wheel (to pin a version: .../pypi/hearthwatch/0.5.1/json)
curl -fsSL -o hearthwatch.whl "$(curl -fsSL https://pypi.org/pypi/hearthwatch/json \
  | python3 -I -c 'import json,sys; print([f["url"] for f in json.load(sys.stdin)["urls"] if f["filename"].endswith(".whl")][0])')"
# 2. verify it against the sha256 PyPI publishes for that file (the "digests" field in the same JSON)
sha256sum hearthwatch.whl
# 3. run it, from outside the folder you are checking (-I: no files from the current folder, no user site,
#    no PYTHON* variables; the wheel is put on the path by hand)
python3 -I -c "import runpy,sys; sys.path.insert(0, 'hearthwatch.whl'); runpy.run_module('hearthwatch.check_repo', run_name='__main__', alter_sys=True)" https://github.com/sindresorhus/is
```

Use it alongside your normal antivirus, not instead of it: it catches known tricks in code, not every kind
of malware. The other two tools, `hearthwatch-keys` and `hearthwatch-scan`, need a little setup: see
**Setup from a clone** below.

## How it works

<p align="center"><img src="docs/how-it-works.svg" alt="How Hearthwatch works: check_repo before you install, scan every day on your server, keys over your git history" width="560"></p>

## Who it's for

Anyone who installs code from the internet: on a Windows, Mac or Linux computer, or on one Linux server (a
small website, a VPS, a homelab) with no security team. It is especially for setups where AI agents install
things and change code by themselves. Big security tools are built for companies. This one is built for one
person, and tells you plainly what it can't see.

## Use it from your coding AI (Claude Code, Codex, Gemini)

Hearthwatch's pre-install check works the same way in all three. Each AI gets one short instruction:
before installing anything new from the internet, run `check_repo`; stop on RED or INCOMPLETE and tell you.

- **Claude Code** (plugin, one step):

  ```
  /plugin install hearthwatch --marketplace ReyesHouse/Hearthwatch
  ```

  It adds a `check` skill (`/hearthwatch:check`). It is an instruction, not a hook: it does not slow down
  your other commands.
- **Gemini CLI** (extension): `gemini extensions install https://github.com/ReyesHouse/Hearthwatch`
  (it loads `GEMINI.md`).
- **Codex** (and any agent that reads `AGENTS.md`): clone Hearthwatch, then copy the text of
  [`AGENTS.md`](AGENTS.md) into your project's `AGENTS.md` or your global `~/.codex/AGENTS.md`.

Works on **Linux, Windows and macOS** for `check_repo` (links and folders) and `keys`. Windows and macOS
notes: the whole-job time limit and the file-size and CPU limits apply on Linux and macOS, not on
Windows; the memory limit applies on Linux only (macOS refuses it). The test suite runs on all three
(GitHub CI: Linux, Windows, macOS). The package watch (`scan`) and the server setup below are Linux only.

## Setup from a clone (settings, and Linux servers)

**On your own computer (Windows, macOS, Linux):** the Quickstart above is all `check_repo` needs. If you'd
rather not install anything, clone this repo and run `python3 -I hw_check.py <link or folder>` from inside it
(`py -3 -I hw_check.py ...` on Windows); the `-I` keeps Python from loading files from the folder you're in.
To use the key search, make a settings file listing your repos and the files that hold your live keys,
then run it:

```sh
# settings: Windows  %APPDATA%\Hearthwatch\config.json
#           macOS    ~/Library/Application Support/Hearthwatch/config.json
#           Linux    ~/.config/hearthwatch/config.json   (or set HEARTHWATCH_CONFIG to any file)
# {"keys": {"repos": ["C:/code/myapp"], "live_secret_files": ["C:/code/myapp/.env"]}}
py -3 -I -m hearthwatch.keys        # Windows (python3 -I -m hearthwatch.keys elsewhere); needs the pip install, not --user
```

Its reports stay in your own user folder. Leave the allowlist and report locations out of your settings unless
you need them elsewhere: the defaults are already private to you.

**On a Linux server (all three tools, run as their own users):** Python 3.10+ and a recent `git` (tested with
2.53). No packages to install.

```sh
git clone https://github.com/ReyesHouse/Hearthwatch.git /opt/hearthwatch
sudo useradd --system --no-create-home hearthwatch-scan   # runs check_repo and scan
sudo useradd --system --no-create-home hearthwatch-keys   # runs keys; give it READ access to the repos you list
sudo mkdir -p /etc/hearthwatch && sudo cp /opt/hearthwatch/config.example.json /etc/hearthwatch/config.json
sudo install -d -m 0700 -o hearthwatch-scan /var/lib/hearthwatch-scan     # scan's private state
sudo install -d -m 0700 -o hearthwatch-keys /var/lib/hearthwatch-keys     # keys' private reports
```

Run `scan hit` as `hearthwatch-scan` too: the state folder is private on purpose.

Edit `/etc/hearthwatch/config.json`. Every key is optional. A missing file means defaults, and a broken file
stops the tool with an error (it never runs half-configured).

## 1. `check_repo`: check before you install

```sh
cd /opt/hearthwatch
sudo -u hearthwatch-scan python3 -I -m hearthwatch.check_repo https://github.com/someone/some-tool
```

It **never runs the repo**. A link is cloned with no checkout (depth 1, hooks off, no submodules, no LFS, no
credentials, https on port 443 only, allowlisted hosts) and every file is read straight out of git objects.
Memory, CPU, file size and time are capped.

It looks for: hidden instructions aimed at AI agents (prompt injection, invisible or right-to-left unicode),
download-and-run (`curl ... | sh`, and a download saved to a file then run on a later line), decode-and-run
(`eval(atob(...))`), install hooks (package.json and pyproject.toml read as real JSON/TOML, so escaped keys
count; a local PEP 517 build backend counts as install-time code), MCP tool poisoning, reading a secret near a
network call (including a secret path built from pieces in Python), GitHub workflow tricks, programs hiding
behind text extensions.

| Exit | Verdict | Meaning |
|---|---|---|
| 0 | GREEN | No known trick found. Not a promise. |
| 1 | YELLOW | Normal for many honest repos (install scripts, workflows). Read the findings. |
| 2 | RED | A high or critical finding. Stop. Have a person look before installing. |
| 3 | error | It couldn't run (bad link, git missing...). |
| 4 | INCOMPLETE | Something couldn't be read. Treat it like RED. |

**Tip for agent setups:** make it a rule that your agents run `check_repo` before installing anything new, and
stop on RED **and on INCOMPLETE or error**. That one habit stops the known "paste this line" tricks it has rules for.

**For programs (CI, agents, dashboards):** add `--json` for one JSON object instead of text: `verdict`, `exit`,
`files`, `read`, `not_read`, `green_with_notes`, `known_okay` and `findings` (severity, rule, file, line, why). Repo
text stays out unless `--show-text` is also given. Refused links and errors come back as JSON too (`"verdict":
"REFUSED"` / `"ERROR"`, exit 3), so a program never has to parse prose.

By default it prints only the rule, file and line, **never text from the repo**: an agent reading the output would
otherwise read the very injection it caught. A person can add `--show-text` to see the lines.

**Your own repos** will often show findings (a security tool's tests are full of tricks; this repo itself
scans **RED** for exactly that reason). Mark reviewed findings as known-okay in the allowlist: each entry is
bound to the file's sha256, so if the file changes, the finding counts again.

```json
[{"file": "tests/test_x.py", "rule": "download-and-run", "sha256": "<sha256 of the file>",
  "reason": "test sample", "review": "2027-06-01"}]
```

## 2. `scan`: the package watch

```sh
sudo -u hearthwatch-scan python3 -I -m hearthwatch.scan scan      # inventory + OSV lookup
sudo -u hearthwatch-scan python3 -I -m hearthwatch.scan hit somepackage 1.2.3   # were we hit?
```

1. **Inventory of what actually runs.** It asks systemd which services are running, follows them to their
   Python venvs (and `PYTHONPATH` folders) and Node projects, and reads installed packages **as text**
   (`dist-info/METADATA`, `node_modules/.package-lock.json`, `/var/lib/dpkg/status`). It never runs
   `pip list` or imports anything, because a malicious `.pth` file runs on Python startup.
2. **OSV.dev lookup** for PyPI and npm: only names and versions leave the machine. `MAL-` advisories are
   malware; CRITICAL/HIGH are flagged; a package that went **backwards** since the last scan is flagged too.
3. **`hit`**: when you read about a compromised package, ask *were we hit?* You get YES (where), NO (not in
   the inventory as of <time>), or UNKNOWN (the inventory is incomplete or missing). UNKNOWN is never NO.
   A running Python/Node service whose packages can't be traced, or a folder it can't read, makes the
   inventory incomplete. Folders that are unreadable on purpose go in `scan.accepted_unreadable`: they are
   named in every report instead.
4. **Honest grades:** an advisory whose severity can't be read is shown as *severity unknown*, never as minor.
   A short answer from OSV is an error, not "clean".

Writes `inventory.json`, `findings.json` and a readable `report.md` to `state_dir`. Run it daily, for example
with a systemd timer:

```ini
# /etc/systemd/system/hearthwatch-scan.service
[Service]
Type=oneshot
User=hearthwatch-scan
WorkingDirectory=/opt/hearthwatch
ExecStart=/usr/bin/python3 -I -m hearthwatch.scan scan
StateDirectory=hearthwatch-scan
StateDirectoryMode=0700
ProtectSystem=strict
NoNewPrivileges=yes
# /etc/systemd/system/hearthwatch-scan.timer
[Timer]
OnCalendar=daily
RandomizedDelaySec=1h
Persistent=true
[Install]
WantedBy=timers.target
```

## 3. `keys`: the leaked-key search

```sh
sudo -u hearthwatch-keys python3 -I -m hearthwatch.keys   # a dedicated user with READ access to the repos (not root)
```

Reads the locally reachable history of the repos in `keys.repos` for key-shaped strings, and fingerprints the keys in your
`keys.live_secret_files`. If a string in history has the **same fingerprint as a key you're using now**, it
counts in `live_keys_in_history`. **Anything above 0 means a live key is in git history: rotate it.** The
report holds the key type and a fingerprint, **never the key**. It exits **4 (incomplete)** if a repo or a
live secret file couldn't be read, and git is run so a repo's own settings can't make it run anything. `details.json` is written 0600; mark reviewed
test keys as known-okay in `keys.allowlist` (`[{"fp", "reason", "review"}]`).

## What it does NOT catch (read this)

- `scan` asks the system service manager (`systemctl`) what runs. Services started with `systemctl --user`,
  containers (Docker, Podman) and programs started by hand are not seen.

- Attacks nobody has reported yet. OSV and the check rules only know known tricks.
- OS packages are inventoried for `hit` but not yet checked against advisories.
- Anything you `exclude`, repos you don't list, and other machines.
- A determined attacker who already has root: they can change anything, including this tool. Keep a copy
  of its reports somewhere else.
- GREEN never means "safe". It means "no known trick found".

### The kennel: every trick that ever fooled it (since 0.4.0)

`tests/kennel.json` holds every trick that once got a wrong GREEN, as inert text with the verdict it must get now
(RED or INCOMPLETE), plus ordinary repos that must stay GREEN and honest install hooks that must stay YELLOW. Nothing
in it is ever run. `python3 -I tests/run_kennel.py` checks them all. A release can't publish unless every case
passes, and each GitHub release carries a `dist-evidence.json`: the exact commit, the wheel and sdist sha256, the
kennel's own sha256 and every case's result. Found a new trick? Send it (see SECURITY.md) and it joins the kennel.

### How to verify a release

Every GitHub release from 0.4.0 has a `dist-evidence.json` attached, written by the release job right after it
builds the files and runs the kennel. From 0.4.1 the kennel runs against the built wheel installed in a clean
environment, and the file says so (`"kennel_tested": "installed wheel"`); 0.4.0 tested the source folder.

To check the wheel PyPI serves **before** you install it:

```sh
# 1. the release's evidence, and the wheel PyPI serves for that version
curl -fsSLO https://github.com/ReyesHouse/Hearthwatch/releases/download/v0.5.1/dist-evidence.json
python3 -I -m pip download --no-deps --only-binary=:all: hearthwatch==0.5.1 -d hw-files   # wheel only: never builds a source archive
# 2. its sha256 must equal the wheel's entry under "files_sha256" in dist-evidence.json
sha256sum hw-files/*.whl                     # macOS: shasum -a 256 hw-files/*.whl
# 3. install that exact checked file
python3 -I -m pip install --no-deps hw-files/hearthwatch-0.5.1-py3-none-any.whl
```

On Windows use `curl.exe` (in PowerShell plain `curl` is a different command), `py -3` instead of `python3`,
and `certutil -hashfile hw-files\hearthwatch-0.5.1-py3-none-any.whl SHA256` to get the hash.

Also in the file: `"verdict": "PASS"`, `"commit"` (it must be the commit the tag points to), `"kennel_passed"`
equal to `"kennel_cases"`, and every case's result. `files_sha256` lists the wheel and the source archive; pip
downloads the wheel. A mismatch: don't install it, and tell us (see SECURITY.md).

**What this does not prove.** The evidence is an unsigned file made by the same GitHub Actions workflow that
builds and publishes. It shows that the file PyPI serves is the one that job built and tested; it can't show that this
repository, its maintainers' accounts or the workflow itself were not compromised. To trust less, check out the
commit and run `python3 -I tests/run_kennel.py` yourself.

### Install-time code (since 0.3.5)

A project that builds with **its own** build backend (`backend-path` in pyproject.toml) runs its own code when
installed from source. That is MEDIUM on its own and HIGH (RED) when the backend file runs commands or reaches
the network. Build tools themselves (setuptools, flit) ship their own backend, so they come back RED: read it and
decide. Since 0.4.0 the script an npm install hook runs (`node scripts/setup`, `python x.py`) is read too: RED when
it runs commands, evaluates code or reaches the network; a hook whose script only prints stays YELLOW. Since 0.5.0
`setup.py`, a local build backend and a hook's Python script are followed into the repo's own modules they import
(`import helper`, `from . import x`, packages and their `__init__.py`; Python files are read with Python's own
parser), like JavaScript `require('./x')`, up to 3 levels. Other scripts are read line by line, not parsed: a
module name built from pieces (`require('child_' + 'process')`), a multi-line `require(` call, or a `/*` at the
start of a line inside a multi-line string can still slip by. Two things ARE read across lines since 0.5.0: an `eval(`/`exec(` decode-and-run split over
up to three lines, and an agent or tool-description sentence wrapped over two. The path folding for secrets reads
Python (with its parser) and JavaScript/TypeScript (as text: literals, `+`, templates, the home folder,
`path.join`, `[..].join`, `String.fromCharCode`); other languages still need the literal path. It is bounded: a
Python file too large to fold is listed under `not read` and the verdict is INCOMPLETE, never a silent GREEN. On
Python 3.10 (no built-in TOML reader) pyproject.toml is read approximately, and escaped key spellings count as
unparsed (a finding).

### The across-files rule (since 0.3.1)

`secret-read-sent-elsewhere` pairs code that names a secret file with a network call anywhere in the repo.
It does not trace data, so it is deliberately broad: SSH clients and cloud tools will be RED. Read the two
places it names and decide. An allowlist entry for it is tied to the file that names the secret; if a new
network call appears somewhere else later, the entry still covers it, so review it on its date.

### Known limits (honest list, from outside review rounds since 0.1)

Before release an outside model reviewed this code eight times, each round hunting for any way a check could report
GREEN, NO or complete while wrong. Each round's findings were fixed and tested, and since 0.4.0 every trick that
fooled it is a kennel case (111 in 0.5.0). Rounds keep finding
ever rarer corners (an unusual `node` option, a key glued to an accented letter in a file name), so more will exist.
When a check cannot be sure, it is built to say UNKNOWN or INCOMPLETE rather than guess; please report any case where
it does not.


- `check_repo`: binary files are not read as text (programs hidden behind text extensions are still flagged; a
  mostly-text file with a few NUL bytes is read and the NUL is reported, since 0.5.0); a workflow that sends a
  secret is YELLOW, not RED, because workflows run in the repo's own CI, not on your machine;
  `.git`, `node_modules` and `__pycache__` folders are skipped in local-folder mode; linked files and folders are
  named, not followed; on non-Linux systems local folders are read by path, without the Linux directory-handle
  protection. File names are shown escaped and truncated, but a hostile name can still be odd prose. Treat all
  output as data.
- `check_repo` install-time code (since 0.5.0): Python is read with its own parser, but names passed around at
  run time are not followed (`o = os; o.system(...)`, `f = eval`, `from os import *`). A command substitution
  inside double quotes (`"$(sh -c ...)"`) is not read for inline-code flags; it still keeps a `prepare` hook
  from counting as a plain build step, so it stays at least YELLOW. Any `getattr(os, ...)` in install-time Python
  counts as running code, even a harmless one.
- `check_repo` JavaScript secret paths (since 0.5.0): JavaScript is read as text, not run or parsed, so it can't
  follow every way a program can name things. A JavaScript file that touches the home folder gets a medium note
  for every file read whose path isn't built from literals alone (so honest config readers get YELLOW notes), and
  shadowed or modified `path`/`os`/`String`/`Array` are never trusted. In such a file the `fs` module must also
  appear in plain shapes only (`const fs = require('fs')`, a plain destructure or a plain `import`, then `fs.name`
  called or read); anything else (`fs[method]`, `(fs)[m]`, `fs.valueOf()`, an alias, passing it along, an escaped
  module name) is one note for the file.
  What can still slip by (GREEN, never a false RED): a file that hides both the home folder (`require('o'+'s')`
  with `g['proc'+'ess']`, or a path passed in from elsewhere) and the read (fetched without naming `fs`, for example
  from a global or a module name built at run time); code crafted to fool the text reader's view of strings,
  templates or regex literals (telling a regex from a division needs a full JavaScript parser); or an aliased
  copy or link call (`fs.cp`, `fs.link`, `fs.symlink` under another name). A read built from pieces inside a string
  or comment counts as an example, not a known read (a medium note in a home-folder file). Known false RED, kept
  on purpose: a secret-file read spelled out in full on one line (`readFileSync(os.homedir()+'/.aws/credentials')`)
  is RED in a repo with a network call, even inside a string, a block comment or a comment after code, because
  the line rules read raw text. Telling
  that example apart from text the file later runs (`eval`, `(0, eval)`, `Function`, a worker) can't be done
  safely by reading text: an attempt opened more false GREENs than the false RED it closed.
- `check_repo` Python 2: install-time Python that doesn't parse as Python 3 is read with line rules only; if
  nothing is found it is INCOMPLETE.
  A Python file with a name of more than 2000 dotted parts (or a bare list of over 2000 `1.` `2.` lines
  with nothing between them) is not parsed, because Python's own parser can take minutes on it; its imports
  become a gap (INCOMPLETE), never a pass.
- `scan`: Node packages come from the lockfile, so aliased or linked packages and a stale lockfile can mislead;
  services started through opaque wrapper scripts can't be traced (traceable runtimes that can't be resolved are
  reported), and a `PYTHONPATH` set in an `EnvironmentFile` is not read. OSV severity is read from the GitHub label
  only, so other advisories show as *severity unknown*; "fixed in" lists candidate versions from all advisories for
  a package; version comparison for downgrades is numeric, so pre-releases can be misordered. Package names and
  versions are sent to OSV.dev: list secret internal package names in `scan.osv_skip`. Package names and paths in
  reports come from files on disk; control characters are removed, but treat them as data. The three state files
  are written one after another; `findings.json` carries `inventory_at`, so a reader can check they belong together.
- `keys`: reads the locally reachable history (every patch from the first commit, binary-marked files as text,
  file names and commit messages); changes that exist only inside merge commits and private-key bodies (only the
  header is matched) are not covered. A shallow or partial
  clone, a grafts file or a failed check is reported as incomplete. It ignores system and global git settings and
  turns off every network protocol, signature checks, pagers and replace refs, but it still reads each repo's own
  `.git/config`: only point it at repos you trust.

## Roadmap

1. **The guard**: a scheduled sweep of the server that sends a phone alert when something breaks or looks
   planted, and an "all clear" when it's fixed, plus a fire drill to prove the checks work.
2. **An advisory hook for agent runtimes**: check a downloaded skill, plugin, MCP server or repo before
   install and show the result, without ever blocking on its own. (The Claude Code plugin and skill shipped
   in 0.2.0.)

## Safety design, in one breath

Alert-only. Unprivileged users. Nothing scanned is executed. Network use is OSV.dev and the git host you
asked for. Reports name the machine and what they don't cover. Every check has a test that forces it red.

## Contributing and reporting bugs

Bug reports and small fixes are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md). If you found a way to trick
Hearthwatch, please report it privately: see [SECURITY.md](SECURITY.md).

## Credits

- Detection rules in `check_repo` adapted from [RepoBeagle](https://github.com/javierbits/repobeagle)
  (Apache-2.0), pinned to commit 581e01e976. See `NOTICE`.
- Thank you to SolanceLab's [stack-guard](https://github.com/SolanceLab/stack-guard) for the ideas.
- Vulnerability data from [OSV.dev](https://osv.dev).

## License

Apache License 2.0. See `LICENSE` and `NOTICE`.
