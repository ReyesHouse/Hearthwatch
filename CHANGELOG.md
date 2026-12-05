# Changelog

## 0.1.1

- README: a plainer opening for anyone looking after one Linux server, a one-minute "try it first" demo, and
  two claims made exact ("what should I inspect", no unmeasured "catches most").
- Every file the tools open is now closed explicitly (no ResourceWarnings in the tests).

## [0.1.0] - unreleased
First public slice of Hearthwatch.
- `check_repo`: check a repo before installing it, without running it (rules adapted from RepoBeagle).
- `scan`: package watch. Inventory of what actually runs (read as text, never executed), OSV lookup,
  malware / high / backwards flags, and `hit` ("were we hit?").
- `keys`: leaked-key search across git history, matched against the keys you use now.
- Settings file (`config.example.json`); no hard-coded paths.
- Honest-by-default: skipped files, untraceable services and unreadable folders mean INCOMPLETE/UNKNOWN, never
  GREEN/NO; unknown severity is shown as unknown; downgrades are reported; repo text is not printed by default.
