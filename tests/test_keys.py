"""Leaked-key search tests: shapes found, the key itself never stored, live keys flagged. All fake values."""
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from hearthwatch import keys  # noqa: E402

FAKE_GH = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
FAKE_TG = "123456789:AA" + "B" * 33
FAKE_CF = "Zz9" * 13 + "Q"     # 40 chars


def run(lines, live=frozenset()):
    return list(keys.scan_text_lines([({"repo": "r", "commit": "c1", "file": "f"}, t) for t in lines], set(live)))



def _wr(path, text):
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)

class TestKeys(unittest.TestCase):
    def test_shapes_found_and_key_never_stored(self):
        out = run([f"token = '{FAKE_GH}'", f"bot {FAKE_TG}", f"CF_API_TOKEN={FAKE_CF}",
                   "-----BEGIN OPENSSH PRIVATE KEY-----"])
        types = {x["type"] for x in out}
        self.assertTrue({"github-token", "telegram-bot-token", "cloudflare-token-near-name", "private-key-block"} <= types, types)
        blob = repr(out)
        for secret in (FAKE_GH, FAKE_TG, FAKE_CF):
            self.assertNotIn(secret, blob)                 # only fingerprints

    def test_live_key_in_history_is_flagged(self):  # forced red
        out = run([f"CF_API_TOKEN={FAKE_CF}"], live={keys.fp(FAKE_CF)})
        self.assertTrue(any(x["live"] for x in out if x["type"] == "cloudflare-token-near-name"))

    def test_env_references_are_not_keys(self):
        self.assertEqual(run(["api_key = process.env.ANTHROPIC_API_KEY_SOMETHING_LONG"]), [])

    def test_paths_are_not_keys(self):
        self.assertEqual([x for x in run(["token_file = /etc/myapp/bot-token.env"]) if x["type"] == "generic-assignment"], [])

    def test_low_variety_placeholders_skipped(self):
        self.assertEqual([x for x in run(["password = 'xxxxxxxxxxxxxxxxxxxxxxxxxxxx'"]) if x["type"] == "generic-assignment"], [])


class TestHardening(unittest.TestCase):
    def test_git_ignores_repo_config_that_could_run_programs(self):
        for flag in ["log.showSignature=false", "gpg.program=false", "core.fsmonitor=false", "core.pager=cat"]:
            self.assertIn(flag, keys.GIT_HARDENED)
        env = keys._git_env()
        self.assertEqual(env["GIT_CONFIG_NOSYSTEM"], "1")
        self.assertEqual(env["GIT_CONFIG_GLOBAL"], os.devnull)

    def test_unreadable_or_missing_live_source_is_an_error_not_silence(self):
        import tempfile
        d = tempfile.mkdtemp()
        ok = os.path.join(d, "app.env")
        with open(ok, "w") as fh:
            fh.write("TOKEN=" + FAKE_GH + "\n")
        old = keys.LIVE_SECRET_FILES
        keys.LIVE_SECRET_FILES = [ok, os.path.join(d, "nothing-*.env")]
        try:
            live, errs = keys.live_fingerprints()
        finally:
            keys.LIVE_SECRET_FILES = old
        self.assertEqual(len(live), 1)
        self.assertTrue(any("matches no usable file" in e for e in errs))


class TestHistoryScope(unittest.TestCase):
    def test_shallow_clone_is_a_gap(self):
        import subprocess
        import tempfile
        src = tempfile.mkdtemp()
        g = ["git", "-c", "user.name=t", "-c", "user.email=t@t", "-C", src]
        subprocess.run(["git", "init", "-q", src], check=True)
        for i in range(2):
            _wr(os.path.join(src, "f"), str(i))
            subprocess.run(g + ["add", "f"], check=True)
            subprocess.run(g + ["commit", "-q", "-m", str(i)], check=True)
        dst = os.path.join(tempfile.mkdtemp(), "c")
        subprocess.run(["git", "clone", "-q", "--depth", "1", "file://" + ("/" if os.name == "nt" else "") + src.replace(os.sep, "/"), dst], check=True)
        self.assertEqual(keys.history_gaps(src), [])
        self.assertTrue(any("shallow" in x for x in keys.history_gaps(dst)))

    def test_backup_only_live_source_is_an_error(self):
        import tempfile
        d = tempfile.mkdtemp()
        _wr(os.path.join(d, "app.env.bak"), "X=1\n")
        old = keys.LIVE_SECRET_FILES
        keys.LIVE_SECRET_FILES = [os.path.join(d, "app.env*")]
        try:
            _, errs = keys.live_fingerprints()
        finally:
            keys.LIVE_SECRET_FILES = old
        self.assertTrue(any("no usable file" in e for e in errs))


class TestHistoryParsing(unittest.TestCase):
    def _repo(self):
        import subprocess
        import tempfile
        d = tempfile.mkdtemp()
        g = ["git", "-c", "user.name=t", "-c", "user.email=t@t", "-C", d]
        subprocess.run(["git", "init", "-q", d], check=True)
        return d, g

    def test_added_line_that_looks_like_a_header_and_commit_message_are_scanned(self):
        import subprocess
        d, g = self._repo()
        with open(os.path.join(d, "notes.txt"), "w", newline="") as fh:
            fh.write("++ " + FAKE_GH + "\n")      # the added line reads '+++ ghp_...' in the patch
        subprocess.run(g + ["add", "notes.txt"], check=True)
        subprocess.run(g + ["commit", "-q", "-m", "token " + FAKE_TG], check=True)
        got = list(keys.scan_text_lines(keys.history_lines(d), set()))
        types = {(x["type"], x["file"]) for x in got}
        self.assertIn(("github-token", "notes.txt"), types)
        self.assertIn(("telegram-bot-token", "(commit message)"), types)

    def test_key_in_a_file_name_is_not_copied_into_the_report(self):
        out = list(keys.scan_text_lines([({"repo": "r", "commit": "c", "file": "dir/" + FAKE_GH + ".txt"},
                                          "token = '" + FAKE_GH + "'")], set()))
        self.assertTrue(out)
        self.assertTrue(all(FAKE_GH not in x["file"] for x in out))

    def test_quoted_patch_path_is_decoded(self):
        self.assertEqual(keys._patch_path('+++ "b/caf\\303\\251.txt"'), "caf\u00e9.txt")
        self.assertEqual(keys._patch_path("+++ /dev/null"), "")
        self.assertEqual(keys._patch_path("+++ b/a b.txt"), "a b.txt")


class TestHistoryCompleteness(unittest.TestCase):
    def test_first_commit_key_in_name_and_repo_settings_cannot_hide_it(self):
        import subprocess
        import tempfile
        d = tempfile.mkdtemp()
        g = ["git", "-c", "user.name=t", "-c", "user.email=t@t", "-C", d]
        subprocess.run(["git", "init", "-q", d], check=True)
        subprocess.run(g + ["config", "log.showRoot", "false"], check=True)      # a repo trying to hide its first commit
        subprocess.run(g + ["config", "diff.noprefix", "true"], check=True)
        with open(os.path.join(d, ".gitattributes"), "w") as fh:
            fh.write("* -diff" + chr(10))                                          # ...and to mark everything binary
        with open(os.path.join(d, "a.txt"), "w") as fh:
            fh.write("t = '" + FAKE_GH + "'" + chr(10))
        with open(os.path.join(d, "x-" + FAKE_GH + ".txt"), "w") as fh:
            fh.write("x" + chr(10))
        subprocess.run(g + ["add", "-A"], check=True)
        subprocess.run(g + ["commit", "-q", "-m", "first"], check=True)
        got = list(keys.scan_text_lines(keys.history_lines(d), set()))
        self.assertTrue(any(x["type"] == "github-token" and x["file"] == "a.txt" for x in got), got)
        self.assertTrue(any(x["file"] == "(a file name)" for x in got), got)


class TestHistoryGapCrash(unittest.TestCase):
    def test_a_crashing_history_check_is_incomplete_not_a_crash(self):  # Daybreak #7 corner, Dec 22 2026
        import tempfile
        from unittest import mock
        d = tempfile.mkdtemp()
        os.makedirs(os.path.join(d, "repo", ".git"))
        out = os.path.join(d, "out")
        with mock.patch.object(keys, "REPOS", [os.path.join(d, "repo")]), \
             mock.patch.object(keys, "OUT", out), \
             mock.patch.object(keys, "live_fingerprints", return_value=({}, [])), \
             mock.patch.object(keys, "allowed", return_value={}), \
             mock.patch.object(keys, "history_lines", return_value=iter([])), \
             mock.patch.object(keys, "history_gaps", side_effect=RuntimeError("git broke")):
            rc = keys.main()
        self.assertEqual(rc, 4)
        with open(os.path.join(out, "summary.json"), encoding="utf-8") as fh:
            self.assertFalse(json.load(fh)["complete"])

    def test_old_summary_is_removed_before_the_run(self):  # Codex round 1: a crash later must not leave "complete"
        import tempfile
        from unittest import mock
        d = tempfile.mkdtemp()
        out = os.path.join(d, "out")
        os.makedirs(out)
        with open(os.path.join(out, "summary.json"), "w", encoding="utf-8") as fh:
            json.dump({"complete": True}, fh)
        with mock.patch.object(keys, "OUT", out), mock.patch.object(keys, "REPOS", []), \
             mock.patch.object(keys, "live_fingerprints", side_effect=RuntimeError("boom")):
            with self.assertRaises(RuntimeError):
                keys.main()
        self.assertFalse(os.path.exists(os.path.join(out, "summary.json")))

class TestEmptyFileNames(unittest.TestCase):
    def test_key_in_the_name_of_an_empty_new_file_is_found(self):
        import subprocess
        import tempfile
        d = tempfile.mkdtemp()
        g = ["git", "-c", "user.name=t", "-c", "user.email=t@t", "-C", d]
        subprocess.run(["git", "init", "-q", d], check=True)
        _wr(os.path.join(d, "x-" + FAKE_GH + ".txt"), "")        # empty file: no +++ line in the patch
        subprocess.run(g + ["add", "-A"], check=True)
        subprocess.run(g + ["commit", "-q", "-m", "empty"], check=True)
        got = list(keys.scan_text_lines(keys.history_lines(d), set()))
        self.assertTrue(any(x["type"] == "github-token" and x["file"] == "(a file name)" for x in got), got)


class TestQuotedNames(unittest.TestCase):
    def test_key_in_a_quoted_empty_file_name_is_found(self):
        import subprocess
        import tempfile
        d = tempfile.mkdtemp()
        g = ["git", "-c", "user.name=t", "-c", "user.email=t@t", "-C", d]
        subprocess.run(["git", "init", "-q", d], check=True)
        name = "caf" + chr(233) + "-" + FAKE_GH + ".txt"        # non-ASCII: git would quote it by default
        _wr(os.path.join(d, name), "")
        subprocess.run(g + ["add", "-A"], check=True)
        subprocess.run(g + ["commit", "-q", "-m", "empty"], check=True)
        got = list(keys.scan_text_lines(keys.history_lines(d), set()))
        self.assertTrue(any(x["type"] == "github-token" and x["file"] == "(a file name)" for x in got), got)

    def test_unquote_handles_escapes(self):
        self.assertEqual(keys._unquote("caf" + chr(92) + "303" + chr(92) + "251"), "caf" + chr(233))


class TestNameSpellings(unittest.TestCase):
    def test_key_glued_to_non_ascii_in_a_name_is_found(self):
        import subprocess
        import tempfile
        d = tempfile.mkdtemp()
        g = ["git", "-c", "user.name=t", "-c", "user.email=t@t", "-C", d]
        subprocess.run(["git", "init", "-q", d], check=True)
        name = "caf" + chr(233) + FAKE_GH + ".txt"            # no separator between the accent and the key
        _wr(os.path.join(d, name), "")
        subprocess.run(g + ["add", "-A"], check=True)
        subprocess.run(g + ["commit", "-q", "-m", "x"], check=True)
        got = list(keys.scan_text_lines(keys.history_lines(d), set()))
        self.assertTrue(any(x["type"] == "github-token" and x["file"] == "(a file name)" for x in got), got)


class TestRedactionSpellings(unittest.TestCase):
    def test_key_glued_to_non_ascii_name_is_redacted_from_content_findings(self):
        name = "caf" + chr(233) + FAKE_GH + ".txt"
        out = list(keys.scan_text_lines([({"repo": "r", "commit": "c", "file": name}, "t = '" + FAKE_TG + "'")], set()))
        self.assertTrue(out)
        self.assertTrue(all(FAKE_GH not in x["file"] for x in out), out)


class TestAllowExpiry(unittest.TestCase):
    def test_expired_entry_counts_again(self):
        import tempfile
        f = os.path.join(tempfile.mkdtemp(), "allow.json")
        with open(f, "w", encoding="utf-8") as fh:
            json.dump([{"fp": "aaa", "reason": "x", "review": "2030-01-01"},
                       {"fp": "bbb", "reason": "x", "review": "2020-01-01"}], fh)
        old = keys.ALLOW
        keys.ALLOW = f
        try:
            got = keys.allowed(today="2026-06-01")
        finally:
            keys.ALLOW = old
        self.assertEqual(set(got), {"aaa"})


if __name__ == "__main__":
    unittest.main()
