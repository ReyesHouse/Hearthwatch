# Changelog

## 0.5.1 (2026-12-23)

A security scan by an outside tool (OpenAI's Codex Security) reported 9 findings; each was checked against the code.
The ones in released code are fixed here, each with a test that fails on 0.5.0, and the fixes went through four rounds
of outside review until nothing blocking was left. Thank you, reviewers.

- **Windows folder checks could read outside the folder** (the one High): `os.path.islink` misses NTFS junctions and
  `O_NOFOLLOW` does nothing on Windows, so a junction inside the folder led the check elsewhere. Junctions and other
  reparse points are never followed now; every opened file must really live inside the folder (its final path is
  checked after opening, against the folder's path resolved once at the start); a file swapped mid-read is a gap.
- **Package inventory**: a venv with `include-system-site-packages = true` now also reads its base Python's packages
  (from `pyvenv.cfg` `home`; none found = incomplete, never a quiet NO). Excluded folders are never read, checked at
  the read itself (venvs, site-packages, single packages, Node lockfiles). Metadata, lockfiles, package.json and the
  dpkg status file are opened only as regular files: a FIFO can no longer hang the scan.
- **Finding limit**: one file can no longer overshoot it or grow memory without bound; work stops when the list is
  full (reported as a gap), and findings your allowlist already covers never use the budget.
- **Key search**: a crash in the history check is INCOMPLETE (exit 4), never a crash, and an old `summary.json` is
  removed before each run so a failed run can't leave "complete" behind.
- **README**: every example runs Python with `-I` (no files from the current folder, no user site, no PYTHON*
  variables), including the wheel-only example, which now puts the wheel on the path itself.
## 0.5.0 (2026-12-07)

An outside reviewer ran 13 inert probes against 0.4.1: 11 came back GREEN and 2 YELLOW. Then it reviewed the fixes
five more times and found more ways around them (and two false REDs the fixes caused), until it approved. Every trick is a kennel case now (111 in all, plus honest look-alikes
that must stay calm), and the 0.4.1 code fails 37 of the first 91. Thank you, reviewer.

- **A secret path built in pieces in JavaScript** (found by an outside tester before release): `~/.aws/credentials`
  made from string fragments, read, and handed to a helper in another file that sends it came back GREEN. Paths
  built from literals, `+`, template strings, `os.homedir()`/`process.env.HOME`, `path.join`/`resolve`,
  `[..].join` and `String.fromCharCode` are now worked out, and a secret one pairs with the network call like a
  literal path (RED). Safety net, coarse on purpose: in a JavaScript file that touches the home folder in any
  spelling, every file read whose path is not built from literals alone is a medium note
  (`home-file-read-sent-elsewhere`), so a hidden home-folder read is never GREEN. Honest tools that read their own
  config through a variable get YELLOW notes; that is the price. Ten review rounds went into this one.
- **`python3 -mevil`** (the module glued to `-m`, or `-um evil`) is followed into the module like `-m evil`.
- **Python 2 install code**: a `setup.py` (or a file it, a build backend or a hook imports) that Python 3 can't parse
  is read with the line rules plus its aliases (`import os as o; o.system(...)`, the `exec "..."` statement), and if
  nothing is found it is a gap (INCOMPLETE), never GREEN. Those rules read code only: the inside of strings and `#`
  comments is blanked first, so a quoted example (`print "example: o.system('id')"`) is not a RED.
- **The `fs` module used dynamically** (found by an outside tester before release): `const fn = fs[method]`, called
  later on a home-folder path, came back GREEN. In a JavaScript file that touches the home folder, the `fs` module
  now has to appear in plain shapes only (`const fs = require('fs')`, a plain destructure, a plain `import`, then
  `fs.name` called or read). Anything else is one medium note for the file: `fs[...]`, `(fs)[m]`,
  `fs.valueOf()[m]`, an alias, passing it along, a computed or quoted destructure key, an odd `require`/`import`
  call, an escaped module or identifier name (`'f\x73'`, `fs`). A list of allowed shapes, not of known
  tricks: two review rounds found a new trick each time a list of tricks was tried. Also new read calls:
  `ReadStream`, `copyFile(Sync)`, `cp(Sync)`, `link(Sync)`, `symlink(Sync)` (a copy of a secret file is a read).
  A string or template that never closes, in a home-folder file, is now a gap (INCOMPLETE), and comments inside
  a template's `${...}` no longer throw the reader off. A `//` comment now ends at every JavaScript line ending
  (`\r`, U+2028, U+2029 too): ending it only at `\n` let a carriage return hide real code as a comment.
  Known false RED, kept on purpose: a secret-file read spelled out in full inside a string or comment, in a repo
  with a network call, stays RED (an outside tester found it; making it an "example" turned real `eval`-run reads YELLOW or
  GREEN, so the safe mistake stays).
- **A read built from pieces inside a string or comment is an example** (same tester): a quoted
  `fs.readFileSync(path.join(os.homedir(), '.aws', 'credentials'))` plus an unrelated `fetch` came back RED. Such a
  read is never a known secret read now; in a home-folder file it stays a medium note. A template's `${...}` is
  still code. Four new kennel cases (111): the three probes, plus a computed `fs` read with no home folder that must
  stay GREEN. The previous candidate fails exactly those three. Five review rounds went into these; the README's
  limits now say plainly what still gets past a text reader (a full JavaScript parser would be needed).

- **Wrapper long flags with a separate value** (found by an outside tester before release): `env --chdir /tmp`,
  `timeout --signal TERM 5`, `sudo --user nobody`, `stdbuf --output L` and `ionice --class idle` made the value look
  like the wrapped command, so `node -e` behind them came back YELLOW. Each wrapper's long flags are now known as
  taking a value or not; an unknown long flag takes the next word only when that word is not a command. Eight new
  kennel cases (six that must be RED, two honest hooks that must stay YELLOW).

- **A NUL byte no longer hides a text file.** One NUL at the top made an agent file or shell script look binary and
  skip every check, while AI readers and bash still read it. Mostly-text files are read with the NULs removed, and
  the NUL itself is reported (`nul-in-text`: HIGH in agent, shell, shebang, workflow, MCP and manifest files,
  medium in other code). A NUL anywhere in the file counts, not only near the start.
- **Install hooks with inline code** are critical: the interpreter's own flags are read like the interpreter reads
  them (`node -pe`, `node --input-type module -e`, `python3 -cCODE`, `sh +e -c`, `perl -le`), while flags meant for a script
  (`node build.js -e prod`) or a tool (`tsc -p`) are not. A `prepare` hook is low only when every `&&` step is a
  known build or cleanup tool with no newline, so `# build` in a comment no longer downgrades it.
- **`npm run X` also runs `preX` and `postX`**, and `prepack`/`postpack`/`preprepare`/`postprepare` count as hooks.
- **`setup.py`** uses the full Python check (`from subprocess import run`, `os.popen` were missed) and, like a local
  build backend and a hook's Python script, is followed into the repo's own modules it imports. Imports are read
  with Python's own parser (comments, `;`, blocks and parentheses), packages run their `__init__.py`, absolute
  imports resolve from the script's folder, the repo root and `backend-path`, and a repo folder named like the
  standard library (`html/`) is followed too. A file that imports more than is kept, or a script skipped as
  binary, is a gap (INCOMPLETE), never a pass.
- **Workflows sending a secret over the network** (`curl ... ${{ secrets.X }}`) are flagged (`gha-secret-sent`,
  medium: it runs in the repo's CI, not on your machine).
- **Commands split over lines**: `curl ... \` then `| sh`; a trailing `|` (also before a comment, blank or comment
  lines); a workflow `run:` continued with `\`; an injection sentence wrapped onto the next line; `eval(` with
  `atob(` on the next line.
- **A hostile file can't stall the check.** Every new pattern was stress-tested with worst-case files and is
  linear; import reading has hard limits that turn into a gap (INCOMPLETE), never a pass. One dotted name
  with thousands of parts, which took Python's own parser 24 s in 0.4.1, is now a gap read in under a second.
- `--version` works on all three commands; README and CHANGELOG tidied.

## 0.4.1 (2026-12-07)

A release double-check of 0.4.0 found these (thank you, reviewer):

- **Imports deeper than Hearthwatch follows are now a gap.** It follows a hook script's local imports 3 levels
  deep; 0.4.0 then stopped quietly, so a payload 4 imports down could come back GREEN. Now that is INCOMPLETE
  (and so is a chain with too many files to follow). The 0.4.0 notes said this already happened; it did not.
- **The release kennel tests the built wheel**, installed in a clean environment, not the source folder, so a
  packaging mistake can't pass. `dist-evidence.json` records that and the package's own version; the version
  check covers `hearthwatch.__version__` too, and publishing by hand also attaches the evidence.
- **Stronger tests** for code nested too deeply to read: a silent skip would now fail them.
- README: correct platform limits (memory cap is Linux only), the no-pip command always takes the latest
  release, and the roadmap no longer lists the plugin that shipped in 0.2.0.

## 0.4.0 (2026-12-07)

From an outside tester's ideas after his 0.3.5 retest (thank you):

- **The kennel.** Every trick that ever fooled Hearthwatch is now a permanent inert fixture with the verdict it must
  get (`tests/kennel.json`, 42 cases: tricks that must be RED with the rule that catches them, ordinary repos that must stay
  GREEN, honest hooks that must stay YELLOW). The runner checks the kennel file itself, so it can't pass empty.
  `tests/run_kennel.py` checks it; the test suite fails if any case slips.
- **`--json`** on `hearthwatch-check`: one JSON object for CI, agents and dashboards. Repo text stays out unless
  `--show-text`. Refusals and errors are JSON too.
- **Install hooks are followed to their script.** Hook commands are split like a shell splits them: `cd`, subshells,
  `npm/yarn/pnpm/bun run` chains, `-r/--require/--import/-m` values and quoted paths are followed, and the scripts
  they run (any extension, or none) plus up to 3 hops of their local imports are read. Commands, code evaluation or
  network there makes it RED (0.3.5 left the escaped-hook case YELLOW). A chain deeper than it follows is INCOMPLETE.
- **Release evidence.** Publishing now requires a passing kennel, and every GitHub release gets `dist-evidence.json`
  (commit, file hashes, kennel sha256, results) attached.
- **CI** on every push and pull request: Linux, Windows and macOS, Python 3.10 and 3.12, read-only.
- **Fixed, found by that CI on its first run:** link checks failed on macOS (it refuses the memory cap, which
  stopped git from starting; the other caps and the time limit still apply there), and the package watch could not
  even load on Windows without the tzdata package (UTC now needs no timezone database).
- **Fixed, also from CI:** on Windows a deeply nested hostile Python file could crash the checker inside Python's
  own parser (small default stack). Parsing now runs with a bigger stack, and code nested too deeply to read is a
  named gap (INCOMPLETE), never a silent skip.

## 0.3.5 (2026-12-07)

From an outside tester's second round (four inputs that 0.3.4 called GREEN) and a newcomer's read (thank you both):

- `package.json` is read as real JSON, so an escaped hook name (`post\u0069nstall`) counts as the hook it is. A
  package.json that isn't valid JSON is a finding, never a clean GREEN.
- `pyproject.toml` is read as real TOML. A local PEP 517 build backend (`backend-path`) counts as install-time code,
  and its file is checked like `setup.py`: RED when it runs commands or reaches the network.
- A download saved to a file and run on a later line (`curl -o x.sh` ... `sh x.sh`, `wget -O`, `--output`, `>`,
  `chmod +x` then run, continuation lines joined) is caught like `curl | sh`.
- A secret path built from pieces in Python (`Path.home() / ".ssh" / ...`, `+`, f-strings, `os.path.join`,
  `expanduser`, `joinpath`, simple variables) is recognised without running anything, and joins the across-files rule.
- A GREEN that still has findings or unread files now says so on its first line.
- README: a three-step "no pip" way to fetch, verify and run the wheel.

## 0.3.4 (2026-12-07)

From a tester running it inside a locked-down sandbox (thank you):

- Link checks no longer fail with a bare error where the machine already sets tighter resource limits (a
  container or sandbox). Hearthwatch now only ever lowers a limit; it never raises one that is already lower.
- A proxy you already set (`HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY`, `NO_PROXY`) is passed to git, so link checks
  work behind a company proxy. Nothing else from your environment is passed on.
- Clearer errors: "git took too long" for a timeout, and "git could not be started on this machine" when the
  system refuses to start it, instead of a bare exception name.

## 0.3.3 (2026-12-06)

From a newcomer's read of the README (thank you):

- The verdict line now says what it lets you conclude: `GREEN: ... (no known tricks found by these checks.
  Not a safety guarantee)`. What was checked moves to its own second line.
- One quickstart instead of two doors: install from PyPI, check a known-fine repo by link, read an annotated
  example result, then optionally watch it catch something. No clone, and no `cd` into the folder you check.
- `hearthwatch-check --version`.

## 0.3.2 (2026-12-06)

- Comments only: a tester's private name is replaced with "an outside tester". No behaviour change.

## 0.3.1 (2026-12-06)

Two bugs found by an outside tester (thank you):

- **Link checks failed on busy accounts.** A process limit counted every process the user owns, so git could
  not start its https helper and every link check ended in a bare error. The limit is gone (time, memory, CPU
  and file-size limits stay), and a failed check now says why in Hearthwatch's own words. Git's raw error text
  is never printed: a remote server can put text in it, and AI agents read this output.
- **Exfiltration split across files was GREEN.** Reading `~/.ssh/id_ed25519` in one file and sending it from
  another got past the "read a secret, then send it" rule, which only looked 4 lines around the read. Now any
  code that names an unmistakable secret file (SSH keys, cloud, git and package credentials, wallets) plus any
  network call anywhere in the repo is HIGH, so RED. This also catches the path and the `open()` on different
  lines, and sends through sockets or other network libraries. Honest cost: libraries that legitimately work
  with SSH keys and the network (an SSH client, for example) now come back RED. That is the point of RED:
  a person looks before it is installed.

## 0.3.0 (2026-12-06)

- One-command install: `pip install "git+https://github.com/ReyesHouse/Hearthwatch@v0.3.0"` adds
  `hearthwatch-check`, `hearthwatch-keys` and `hearthwatch-scan`. No dependencies.
- Run the installed commands from outside the folder you are checking (an installed command is not
  isolated: PYTHONPATH or a same-named program in the current folder could run first). Inside it, use
  `python3 -I hw_check.py`.
- README: install section, and a plain note to use it alongside an antivirus, not instead of one.

## 0.2.1 (2026-12-06)

- README rewritten for everyone: which tools run on Windows, macOS and Linux, and "Try it first" for Windows.
- Windows: settings and allowlists now live in `%APPDATA%\Hearthwatch` and key-search reports in
  `%LOCALAPPDATA%\Hearthwatch`, not `C:\etc` / `C:\var`. Any user can create folders at the root of `C:`, so
  another account could have planted an allowlist that hides findings. No user folder found = a clear stop,
  never a guess. macOS and Linux laptops get a per-user folder too.
- A settings error now exits 3 (ERROR: stop), not 1 (which means YELLOW).

## 0.2.0 (2026-12-06)

- Plugin for Claude Code (`/plugin install hearthwatch --marketplace ReyesHouse/Hearthwatch`), adding a
  `check` skill that runs `check_repo` before installs and stops on RED/INCOMPLETE.
- The same instruction for Gemini CLI (extension, `GEMINI.md`) and Codex (`AGENTS.md`).
- Windows: link checks failed because the clean git environment dropped `SYSTEMROOT` (Windows networking
  needs it). It is now kept on Windows only, with no credentials or git settings carried over. The check
  failed safe (ERROR, never a false GREEN).

## 0.1.3

- `check_repo`: fixes a memory problem introduced in 0.1.2. Link mode read every file of a repo into memory at
  once, so a small, highly compressible hostile repo could exhaust memory (3.7 MB repo: 1.6 GB). Files are now
  read in bundles of at most 16 MB (same repo: 67 MB). Thanks to the reviewer who reported it.

## 0.1.2

- `check_repo`: a HIGH finding (a program disguised as text, download-and-run, decode-and-run, tool poisoning and
  similar) now gives RED, so "stop on RED" also stops on these. A hidden instruction in an agent file is critical
  when a secret or a send appears within 4 lines, not only on the same line.
  A plain npm install script (no download, no decoding) is now medium (YELLOW): it is common in honest repos.
- `check_repo`: reads git objects with two `git cat-file` runs in total instead of two per file (fast on big repos);
  the "... more" count only counts findings actually shown.
- `keys`: allowlist entries stop counting after their `review` date; an unreadable allowlist is reported.
- `scan`: "fixed in" shows the newest versions (sorted as versions, not text); a lockfile that is a link is a gap.
- README: names what `scan` does not see (user services, containers). Dead code removed; version number fixed.

## 0.1.1

- README: a plainer opening for anyone looking after one Linux server, a one-minute "try it first" demo, and
  two claims made exact ("what should I inspect", no unmeasured "catches most").
- Every file the tools open is now closed explicitly (no ResourceWarnings in the tests).

## [0.1.0] - 2026-12-05
First public slice of Hearthwatch.
- `check_repo`: check a repo before installing it, without running it (rules adapted from RepoBeagle).
- `scan`: package watch. Inventory of what actually runs (read as text, never executed), OSV lookup,
  malware / high / backwards flags, and `hit` ("were we hit?").
- `keys`: leaked-key search across git history, matched against the keys you use now.
- Settings file (`config.example.json`); no hard-coded paths.
- Honest-by-default: skipped files, untraceable services and unreadable folders mean INCOMPLETE/UNKNOWN, never
  GREEN/NO; unknown severity is shown as unknown; downgrades are reported; repo text is not printed by default.
