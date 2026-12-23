"""Package watch tests. Fixtures are fake folders; nothing real is read and no network is used."""
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from hearthwatch import scan  # noqa: E402

NOW = 1900000000.0   # an invented fixture clock


def write(p: Path, text: str):
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")


class Fixture(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.d = Path(self.tmp.name)
        venv = self.d / "venv"
        write(venv / "pyvenv.cfg", "home = /usr/bin\n")
        site = venv / "lib" / "python3.14" / "site-packages"
        write(site / "samplelib-1.4.0.dist-info" / "METADATA", "Metadata-Version: 2.1\nName: samplelib\nVersion: 1.4.0\n\nbody\nName: fake\n")
        write(site / "evil-1.0.dist-info" / "METADATA", "Name: evil\nVersion: 1.0\n")
        write(site / "evil.pth", "import os; os.system('touch PWNED')\n")   # must never execute
        node = self.d / "app"
        write(node / "node_modules" / ".package-lock.json", json.dumps({"lockfileVersion": 3, "packages": {
            "": {"name": "app"},
            "node_modules/padkit": {"version": "1.3.0"},
            "node_modules/a/node_modules/colorkit": {"version": "5.0.0"},
            "node_modules/linked": {"link": True}}}))
        write(self.d / "dpkg" / "status", "Package: libsample\nStatus: install ok installed\nVersion: 3.0.13\n\n"
                                          "Package: gone\nStatus: deinstall ok config-files\nVersion: 1\n")
        scan.DPKG_STATUS = self.d / "dpkg" / "status"
        self.roots = {"python_envs": [str(venv)], "node_roots": [str(node)], "system_python": False,
                      "excluded_units": ["delta.service"]}

    def tearDown(self):
        self.tmp.cleanup()


class TestReadmeExamples(unittest.TestCase):
    def test_installed_commands_run_isolated(self):  # Daybreak #1, Dec 22 2026: no files from the current folder
        import re
        readme = Path(__file__).resolve().parent.parent / "README.md"
        bad = []
        for n, line in enumerate(readme.read_text(encoding="utf-8").splitlines(), 1):
            code = line.split("#", 1)[0]
            runs = re.search(r"\b(python3?|py\s+-3)\s+(-[A-Za-z]+\s+)*-[mc]\s", code)   # -m and -c (Codex round 1)
            if runs and not re.search(r"\b(python3?|py\s+-3)\s+(-[A-Za-z]+\s+)*-I\b", code):
                bad.append(f"{n}: {line.strip()}")
        self.assertEqual(bad, [])

class TestInventory(Fixture):
    def test_reads_python_node_and_ubuntu_as_text(self):
        inv = scan.build_inventory(self.roots, NOW)
        self.assertIn("1.4.0", inv["packages"]["PyPI"]["samplelib"])
        self.assertNotIn("fake", inv["packages"]["PyPI"])          # only the header block counts
        self.assertIn("1.3.0", inv["packages"]["npm"]["padkit"])
        self.assertIn("5.0.0", inv["packages"]["npm"]["colorkit"])    # nested (transitive) package
        self.assertNotIn("linked", inv["packages"]["npm"])
        self.assertIn("libsample", inv["packages"]["Ubuntu"])
        self.assertNotIn("gone", inv["packages"]["Ubuntu"])
        self.assertTrue(inv["complete"])
        self.assertEqual(inv["machine"], "server")

    def test_excluded_system_python_dir_is_never_read(self):  # Daybreak #3, Dec 22 2026
        import re
        dist = self.d / "sysdist"
        write(dist / "hidden-2.0.dist-info" / "METADATA", "Name: hidden\nVersion: 2.0\n")
        old = scan.SYSTEM_PY_DIRS
        scan.SYSTEM_PY_DIRS = [str(dist)]
        scan.EXCLUDE = re.compile(re.escape(str(dist)))
        self.addCleanup(setattr, scan, "SYSTEM_PY_DIRS", old)
        self.addCleanup(setattr, scan, "EXCLUDE", scan.config.NEVER)
        inv = scan.build_inventory(dict(self.roots, system_python=True), NOW)
        self.assertNotIn("hidden", inv["packages"].get("PyPI", {}))

    @unittest.skipUnless(hasattr(os, "mkfifo"), "needs FIFOs")
    def test_fifo_metadata_never_hangs(self):  # Daybreak #6, Dec 22 2026
        import threading
        site = self.d / "venv" / "lib" / "python3.14" / "site-packages"
        (site / "pipe-1.0.dist-info").mkdir()
        os.mkfifo(site / "pipe-1.0.dist-info" / "METADATA")
        res = {}
        t = threading.Thread(target=lambda: res.setdefault("inv", scan.build_inventory(self.roots, NOW)), daemon=True)
        t.start()
        t.join(10)
        self.assertFalse(t.is_alive(), "inventory hung on a FIFO")
        self.assertFalse(res["inv"]["complete"])            # the unreadable entry is a gap, never a quiet NO
    def test_venv_that_inherits_system_packages_reads_them(self):  # Daybreak #2 (applies to released code too)
        dist = self.d / "sysdist2"
        write(dist / "basepkg-3.1.dist-info" / "METADATA", "Name: basepkg\nVersion: 3.1\n")
        write(self.d / "venv" / "pyvenv.cfg", "home = /usr/bin\ninclude-system-site-packages = true\n")
        old = scan.SYSTEM_PY_DIRS
        scan.SYSTEM_PY_DIRS = [str(dist)]
        self.addCleanup(setattr, scan, "SYSTEM_PY_DIRS", old)
        inv = scan.build_inventory(self.roots, NOW)                     # system_python is False in the roots
        self.assertIn("3.1", inv["packages"]["PyPI"].get("basepkg", []))

    def test_inheriting_venv_reads_its_own_base_python(self):  # Codex round 2: use pyvenv.cfg home, not only defaults
        base = self.d / "basepy"
        write(base / "lib" / "python3.14" / "site-packages" / "basepkg2-1.0.dist-info" / "METADATA", "Name: basepkg2\nVersion: 1.0\n")
        (base / "bin").mkdir(parents=True, exist_ok=True)
        write(self.d / "venv" / "pyvenv.cfg", f"home = {base / 'bin'}\ninclude-system-site-packages = true\n")
        old = scan.SYSTEM_PY_DIRS
        scan.SYSTEM_PY_DIRS = []
        self.addCleanup(setattr, scan, "SYSTEM_PY_DIRS", old)
        inv = scan.build_inventory(self.roots, NOW)
        self.assertIn("1.0", inv["packages"]["PyPI"].get("basepkg2", []))

    def test_inheriting_venv_with_unfound_base_is_incomplete(self):
        write(self.d / "venv" / "pyvenv.cfg", f"home = {self.d / 'nowhere' / 'bin'}\ninclude-system-site-packages = true\n")
        old = scan.SYSTEM_PY_DIRS
        scan.SYSTEM_PY_DIRS = []
        self.addCleanup(setattr, scan, "SYSTEM_PY_DIRS", old)
        self.assertFalse(scan.build_inventory(self.roots, NOW)["complete"])

    def test_excluded_site_packages_inside_a_venv_is_never_read(self):  # Codex round 2, #3
        import re
        scan.EXCLUDE = re.compile(r"site-packages")
        self.addCleanup(setattr, scan, "EXCLUDE", scan.config.NEVER)
        inv = scan.build_inventory(self.roots, NOW)
        self.assertNotIn("samplelib", inv["packages"].get("PyPI", {}))

    def test_excluded_node_root_is_never_read(self):
        import re
        scan.EXCLUDE = re.compile(re.escape(str(self.d / "app")))
        self.addCleanup(setattr, scan, "EXCLUDE", scan.config.NEVER)
        inv = scan.build_inventory(self.roots, NOW)
        self.assertNotIn("padkit", inv["packages"].get("npm", {}))
    def test_excluded_package_inside_an_allowed_site_is_never_read(self):  # Codex round 3: enforce at the read
        import re
        scan.EXCLUDE = re.compile(r"evil-1\.0\.dist-info")
        self.addCleanup(setattr, scan, "EXCLUDE", scan.config.NEVER)
        inv = scan.build_inventory(self.roots, NOW)
        self.assertNotIn("evil", inv["packages"].get("PyPI", {}))
        self.assertIn("samplelib", inv["packages"]["PyPI"])
    def test_excluded_node_modules_lockfile_is_never_read(self):  # Codex round 4: enforce at the lockfile read
        import re
        scan.EXCLUDE = re.compile(r"node_modules")
        self.addCleanup(setattr, scan, "EXCLUDE", scan.config.NEVER)
        items, _ = scan.read_node_root(str(self.d / "app"))
        self.assertEqual(items, [])
    def test_scanned_code_never_runs(self):  # a bad .pth must not execute
        scan.build_inventory(self.roots, NOW)
        self.assertFalse(any(self.d.rglob("PWNED")) or os.path.exists("PWNED"))

    def test_unreadable_place_makes_it_incomplete_not_silent(self):  # forced red
        roots = dict(self.roots, node_roots=self.roots["node_roots"] + [str(self.d / "nothing")])
        inv = scan.build_inventory(roots, NOW)
        self.assertFalse(inv["complete"])

    def test_report_names_what_it_does_not_cover(self):
        inv = scan.build_inventory(self.roots, NOW)
        self.assertTrue(any("attacks nobody has reported yet" in x for x in inv["not_covered"]))


class TestPythonPath(Fixture):
    def test_pythonpath_folder_is_inventoried(self):  # a service may load a package from vendor/, not its venv
        vendor = self.d / "vendor"
        write(vendor / "certkit-3.0.1.dist-info" / "METADATA", "Name: certkit\nVersion: 3.0.1\n")
        roots = dict(self.roots, python_paths=[str(vendor)])
        inv = scan.build_inventory(roots, NOW)
        self.assertIn(str(vendor), inv["packages"]["PyPI"]["certkit"]["3.0.1"])

    def test_unreadable_pythonpath_is_named_not_shown_as_empty(self):
        import unittest.mock as um
        vendor = self.d / "vendor"
        write(vendor / "x.txt", "")
        roots = dict(self.roots, python_paths=[str(vendor)])
        real, real_ls = os.access, os.listdir

        def ls(p):
            if str(p) == str(vendor):
                raise PermissionError(13, "denied")
            return real_ls(p)
        with um.patch.object(scan.os, "access", lambda p, m: False if str(p) == str(vendor) else real(p, m)),                 um.patch.object(scan.os, "listdir", ls):
            inv = scan.build_inventory(roots, NOW)
        self.assertEqual(inv["unreadable_python_paths"], [str(vendor)])
        self.assertTrue(any(str(vendor) in x for x in inv["not_covered"]))

    def test_pythonpath_read_from_unit_environment(self):
        out = {"list-units": "gamma.service loaded active running x\n",
               "show": "WorkingDirectory=/opt/x\nExecStart={ path=/v/bin/gamma ; argv[]=/v/bin/gamma run ; }\n"
                       "Environment=HOME=/h PYTHONPATH=/srv/gamma/lib:/srv/gamma/extra\n"}
        svc = scan.running_services(runner=lambda c: out["list-units" if "list-units" in c else "show"])
        self.assertEqual(svc[0]["pythonpath"], ["/srv/gamma/lib", "/srv/gamma/extra"])


class TestRoots(unittest.TestCase):
    def test_services_map_to_venvs_and_node_projects_and_excluded_folders_are_left_out(self):
        import re
        scan.EXCLUDE = re.compile(r"^/srv/omega(/|$)")
        self.addCleanup(setattr, scan, "EXCLUDE", scan.config.NEVER)
        files = {"/srv/alpha-venv/pyvenv.cfg", "/srv/beta/packages/backend/dist/index.js", "/srv/epsilon/src/main.mjs", "/srv/beta/node_modules/.package-lock.json",
                 "/srv/epsilon/package-lock.json"}
        exists = lambda p: p in files or any(f.startswith(p.rstrip("/") + "/") for f in files)
        services = [
            {"unit": "alpha.service", "wd": "/srv/alpha", "argv": ["/srv/alpha-venv/bin/python", "-m", "x"]},
            {"unit": "beta.service", "wd": "/srv/beta/packages/backend", "argv": ["/usr/bin/node", "dist/index.js"]},
            {"unit": "epsilon.service", "wd": "", "argv": ["/usr/bin/node", "/srv/epsilon/src/main.mjs"]},
            {"unit": "delta.service", "wd": "", "argv": ["/usr/bin/python3", "/srv/delta/x.py"]},
            {"unit": "omega.service", "wd": "/srv/omega/room", "argv": ["/usr/bin/python3", "x.py"]},
            {"unit": "observer.service", "wd": "", "argv": ["/usr/bin/python3", "/opt/observer/observer.py"]},
        ]
        r = scan.roots_from_services(services, exists=exists)
        self.assertEqual(r["python_envs"], ["/srv/alpha-venv"])
        self.assertIn("/srv/beta", r["node_roots"])
        self.assertIn("/srv/epsilon", r["node_roots"])
        self.assertEqual(r["excluded_units"], ["omega.service"])
        self.assertTrue(r["system_python"])


class TestOSV(Fixture):
    def test_malware_high_other_and_pagination(self):  # forced red: MAL- found
        inv = scan.build_inventory(self.roots, NOW)
        calls = []

        def post(url, body):
            calls.append(body)
            if body["queries"][0].get("page_token"):
                return {"results": [{"vulns": [{"id": "GHSA-page2"}]}]}
            res = []
            for q in body["queries"]:
                n = q["package"]["name"]
                if n == "evil":
                    res.append({"vulns": [{"id": "MAL-0000-1"}]})
                elif n == "samplelib":
                    res.append({"vulns": [{"id": "GHSA-high"}], "next_page_token": "t1"})
                else:
                    res.append({})
            return {"results": res}
        details = {"MAL-0000-1": {"id": "MAL-0000-1", "summary": "Malicious code in evil"},
                   "GHSA-high": {"id": "GHSA-high", "database_specific": {"severity": "HIGH"}, "summary": "x"},
                   "GHSA-page2": {"id": "GHSA-page2", "summary": "y"}}
        findings, asked = scan.osv_findings(inv, post=post, get=lambda u: details[u.rsplit("/", 1)[1]])
        lv = {(f["name"], f["id"]): f["level"] for f in findings}
        self.assertEqual(lv[("evil", "MAL-0000-1")], "malware")
        self.assertEqual(lv[("samplelib", "GHSA-high")], "high")
        self.assertEqual(lv[("samplelib", "GHSA-page2")], "unknown")      # came from page 2; no severity label
        self.assertTrue(all(set(q) <= {"package", "version", "page_token"} for c in calls for q in c["queries"]))
        self.assertEqual(asked, 4)                                       # Ubuntu not sent to OSV

    def test_report_groups_by_package_and_names_fix_and_machine(self):
        inv = scan.build_inventory(self.roots, NOW)
        out = {"generated_at": NOW, "queried": 4, "findings": [
            {"ecosystem": "PyPI", "name": "evil", "version": "1.0", "id": "MAL-1", "level": "malware", "fixed_in": [], "where": ["v"]},
            {"ecosystem": "PyPI", "name": "samplelib", "version": "1.4.0", "id": "A", "level": "high", "fixed_in": ["1.5.0"], "where": ["v"]},
            {"ecosystem": "PyPI", "name": "samplelib", "version": "1.4.0", "id": "B", "level": "other", "fixed_in": ["1.5.0"], "where": ["v"]}]}
        r = scan.render_report(inv, out)
        self.assertIn("Package watch report: server", r)
        self.assertIn("Malware: 1 packages", r)
        self.assertIn("PyPI samplelib 1.4.0: 1 high, 1 other; fixed in 1.5.0", r)
        self.assertIn("## Not covered", r)
        self.assertIn("never a promise", r)

    def test_only_names_and_versions_leave_the_server(self):
        inv = scan.build_inventory(self.roots, NOW)
        sent = []
        scan.osv_findings(inv, post=lambda u, b: sent.append(json.dumps(b)) or {"results": [{} for _ in b["queries"]]},
                          get=lambda u: {})
        blob = " ".join(sent)
        self.assertNotIn(str(self.d), blob)                               # no paths
        self.assertNotIn("libsample", blob)


class TestDowngrades(Fixture):
    def test_sync_undoing_a_fix_is_found(self):  # forced red
        inv = scan.build_inventory(self.roots, NOW)
        prev = json.loads(json.dumps(inv))
        w = inv["packages"]["PyPI"]["samplelib"]["1.4.0"]
        prev["packages"]["PyPI"]["samplelib"] = {"1.4.9": list(w)}
        d = scan.downgrades(prev, inv)
        self.assertEqual([(x["name"], x["old"], x["new"]) for x in d], [("samplelib", "1.4.9", "1.4.0")])

    def test_upgrade_or_first_run_is_not_a_downgrade(self):
        inv = scan.build_inventory(self.roots, NOW)
        self.assertEqual(scan.downgrades(None, inv), [])
        prev = json.loads(json.dumps(inv))
        prev["packages"]["PyPI"]["samplelib"] = {"1.3.0": list(inv["packages"]["PyPI"]["samplelib"]["1.4.0"])}
        self.assertEqual(scan.downgrades(prev, inv), [])


class TestHit(Fixture):
    def test_yes_no_unknown(self):
        inv = scan.build_inventory(self.roots, NOW)
        self.assertTrue(scan.hit(inv, "padkit", None, NOW).startswith("YES, in the server inventory"))
        no = scan.hit(inv, "somepackage", None, NOW)
        self.assertTrue(no.startswith("NO, somepackage is not in the server inventory as of "), no)   
        self.assertTrue(scan.hit(inv, "somepackage", None, NOW + 27 * 3600).startswith("UNKNOWN"))   # stale
        inv["complete"] = False
        self.assertTrue(scan.hit(inv, "somepackage", None, NOW).startswith("UNKNOWN"))               # partial
        self.assertTrue(scan.hit(None, "x", None, NOW).startswith("UNKNOWN"))

    def test_version_specific(self):
        inv = scan.build_inventory(self.roots, NOW)
        self.assertTrue(scan.hit(inv, "samplelib", "1.4.0", NOW).startswith("YES"))
        self.assertTrue(scan.hit(inv, "samplelib", "9.9.9", NOW).startswith("NO"))


class TestCoverageGaps(unittest.TestCase):
    def test_untraceable_runtime_service_makes_inventory_incomplete(self):
        self.addCleanup(setattr, scan, "EXTRA_NODE_ROOTS", scan.EXTRA_NODE_ROOTS)
        scan.EXTRA_NODE_ROOTS = []
        services = [{"unit": "wrapped.service", "wd": "", "argv": ["/usr/bin/env", "node", "server.js"], "pythonpath": []},
                    {"unit": "plain.service", "wd": "", "argv": ["/usr/sbin/sshd", "-D"], "pythonpath": []}]
        r = scan.roots_from_services(services, exists=lambda p: False)
        self.assertEqual(r["unmapped"], ["wrapped.service"])
        inv = scan.build_inventory(dict(r, system_python=False), NOW)
        self.assertFalse(inv["complete"])
        self.assertTrue(scan.hit(inv, "anything", None, NOW).startswith("UNKNOWN"))

    def test_missing_extra_root_is_a_gap(self):
        old = scan.EXTRA_NODE_ROOTS
        scan.EXTRA_NODE_ROOTS = ["/nowhere/tool"]
        try:
            r = scan.roots_from_services([], exists=lambda p: False)
        finally:
            scan.EXTRA_NODE_ROOTS = old
        self.assertTrue(any("missing" in u for u in r["unmapped"]))


class TestZeroDeps(unittest.TestCase):
    def test_node_script_without_packages_is_fine_and_unreadable_is_a_gap(self):
        import tempfile
        d = tempfile.mkdtemp()
        os.makedirs(os.path.join(d, "nodeps"))
        with open(os.path.join(d, "nodeps", "package.json"), "w") as fh:
            fh.write('{"name": "x", "dependencies": {}}')
        os.makedirs(os.path.join(d, "bare"))
        withdeps = os.path.join(d, "withdeps")
        os.makedirs(withdeps)
        with open(os.path.join(withdeps, "package.json"), "w") as fh:
            fh.write('{"dependencies": {"padkit": "^1.0.0"}}')
        self.assertEqual(scan._node_without_lockfile(os.path.join(d, "nodeps").replace(os.sep, "/")), "none")
        self.assertEqual(scan._node_without_lockfile(os.path.join(d, "bare").replace(os.sep, "/")), "none")
        self.assertEqual(scan._node_without_lockfile(withdeps.replace(os.sep, "/")), "gap")


class TestOsvHonesty(unittest.TestCase):
    def test_short_osv_answer_is_an_error_not_clean(self):
        inv = {"packages": {"PyPI": {"a": {"1": ["/x"]}, "b": {"1": ["/x"]}}, "npm": {}}}
        with self.assertRaises(RuntimeError):
            scan.osv_findings(inv, post=lambda u, b: {"results": [{}]}, get=lambda u: {})

    def test_unreadable_or_unlabeled_severity_is_unknown_and_mal_id_stays_malware(self):
        self.assertEqual(scan.level_of({"id": "X-1", "_unfetched": True}), "unknown")
        self.assertEqual(scan.level_of({"id": "PYSEC-1"}), "unknown")
        self.assertEqual(scan.level_of({"id": "G", "database_specific": {"severity": "MODERATE"}}), "other")
        inv = {"packages": {"PyPI": {"evil": {"1": ["/x"]}}, "npm": {}}}
        def get(u):
            raise OSError("down")
        f, _ = scan.osv_findings(inv, post=lambda u, b: {"results": [{"vulns": [{"id": "MAL-0000-9"}]}]}, get=get)
        self.assertEqual(f[0]["level"], "malware")

    def test_downgrade_at_one_place_seen_even_if_old_version_lives_elsewhere(self):
        prev = {"packages": {"PyPI": {"certkit": {"2.0": ["/a"], "1.0": ["/b"]}}}}
        inv = {"packages": {"PyPI": {"certkit": {"1.0": ["/a", "/b"]}}}}
        d = scan.downgrades(prev, inv)
        self.assertEqual([(x["where"], x["old"], x["new"]) for x in d], [("/a", "2.0", "1.0")])

    def test_report_shows_downgrades(self):
        inv = {"complete": True, "not_covered": [], "excluded_units": []}
        out = {"generated_at": NOW, "queried": 1, "findings": [],
               "downgrades": [{"ecosystem": "PyPI", "name": "certkit", "where": "/a", "old": "2.0", "new": "1.0"}]}
        self.assertIn("certkit: 2.0 -> 1.0 in /a", scan.render_report(inv, out))


class TestNodeAndGenerations(unittest.TestCase):
    def test_lockless_project_with_installed_modules_is_a_gap(self):
        import tempfile
        d = tempfile.mkdtemp()
        with open(os.path.join(d, "package.json"), "w") as fh:
            fh.write('{"name": "x"}')
        os.makedirs(os.path.join(d, "node_modules", "padkit"))
        self.assertEqual(scan._node_without_lockfile(d.replace(os.sep, "/")), "gap")

    def test_failed_advisory_check_is_written_not_left_stale(self):
        import tempfile
        import unittest.mock as um
        st = Path(tempfile.mkdtemp())
        inv = {"generated_at": NOW, "complete": True, "packages": {"PyPI": {}, "npm": {}, "Ubuntu": {}},
               "excluded_units": [], "not_covered": [], "sources": []}
        with um.patch.object(scan, "STATE", st), um.patch.object(scan, "running_services", lambda: []), \
                um.patch.object(scan, "build_inventory", lambda r, n: inv), \
                um.patch.object(scan, "osv_findings", side_effect=OSError("down")):
            rc = scan.main(["scan"])
        self.assertEqual(rc, 3)
        out = json.loads((st / "findings.json").read_text(encoding="utf-8"))
        self.assertFalse(out["inventory_complete"])
        self.assertTrue(out["advisory_status"].startswith("failed"))
        self.assertIn("NOT a clean bill", (st / "report.md").read_text(encoding="utf-8"))


class TestHitAndNode(unittest.TestCase):
    def test_pypi_names_and_versions_compare_like_pip(self):
        inv = {"generated_at": NOW, "complete": True,
               "packages": {"PyPI": {"sample_lib": {"1.0": ["/x"]}}, "npm": {}, "Ubuntu": {}}}
        self.assertTrue(scan.hit(inv, "sample-lib", None, NOW).startswith("YES"))
        self.assertTrue(scan.hit(inv, "Sample.Lib", "1.0.0", NOW).startswith("YES"))
        self.assertTrue(scan.hit(inv, "sample-lib", "1.1", NOW).startswith("NO"))

    def test_relative_entrypoint_uses_its_own_project_first(self):
        files = {"/srv/zeta/package-lock.json", "/srv/zeta/app/package-lock.json", "/srv/zeta/app/main.js"}
        svc = [{"unit": "z.service", "wd": "/srv/zeta", "argv": ["/usr/bin/node", "app/main.js"], "pythonpath": []}]
        old = scan.EXTRA_NODE_ROOTS
        scan.EXTRA_NODE_ROOTS = []
        try:
            r = scan.roots_from_services(svc, exists=lambda p: p in files)
        finally:
            scan.EXTRA_NODE_ROOTS = old
        self.assertEqual(r["node_roots"], ["/srv/zeta/app"])

    def test_empty_manifest_with_modules_above_is_a_gap(self):
        d = tempfile.mkdtemp()
        os.makedirs(os.path.join(d, "node_modules", "padkit"))
        sub = os.path.join(d, "app")
        os.makedirs(sub)
        with open(os.path.join(sub, "package.json"), "w") as fh:
            fh.write('{"name": "x"}')
        self.assertEqual(scan._node_without_lockfile(sub.replace(os.sep, "/")), "gap")

    def test_unreadable_metadata_makes_inventory_incomplete(self):
        d = Path(tempfile.mkdtemp())
        (d / "broken-1.0.dist-info").mkdir()
        (d / "broken-1.0.dist-info" / "METADATA").write_text("no header here" + chr(10))
        roots = {"python_envs": [], "node_roots": [], "system_python": False, "python_paths": [str(d)],
                 "excluded_units": []}
        inv = scan.build_inventory(roots, NOW)
        self.assertFalse(inv["complete"])
        self.assertTrue(inv["unreadable_metadata"])


class TestHitPrivacyNode(unittest.TestCase):
    def test_pep440_equality(self):
        for a, b in [("1.0rc1", "1.0-rc1"), ("1.0RC1", "1.0c1"), ("1.0.0", "1"), ("1.0-1", "1.0.post1"),
                     ("1.0a1", "1.0alpha1"), ("v2.1", "2.1"), ("1.0.dev0", "1.0dev"), ("01.2", "1.2")]:
            self.assertTrue(scan._ver_eq("PyPI", a, b), (a, b))
        for a, b in [("1.0rc1", "1.0"), ("1.0", "1.0.1"), ("1.0a1", "1.0b1")]:
            self.assertFalse(scan._ver_eq("PyPI", a, b), (a, b))

    def test_private_package_never_sent_whatever_the_spelling(self):
        sent = []
        def post(url, body):
            sent.extend(q["package"]["name"] for q in body["queries"])
            return {"results": [{} for _ in body["queries"]]}
        inv = {"packages": {"PyPI": {"Sample_Private": {"1.0": ["/x"]}, "padkit": {"1.0": ["/x"]}}, "npm": {}}}
        old = scan.OSV_SKIP
        scan.OSV_SKIP = {"sample-private"}
        try:
            scan.osv_findings(inv, post=post, get=lambda u: {})
        finally:
            scan.OSV_SKIP = old
        self.assertEqual(sent, ["padkit"])

    def test_entrypoint_outside_a_locked_working_directory_is_not_covered_by_it(self):
        files = {"/srv/eta/package-lock.json", "/srv/theta/main.js"}
        svc = [{"unit": "e.service", "wd": "/srv/eta", "argv": ["/usr/bin/node", "/srv/theta/main.js"], "pythonpath": []}]
        old = scan.EXTRA_NODE_ROOTS
        scan.EXTRA_NODE_ROOTS = []
        try:
            r = scan.roots_from_services(svc, exists=lambda p: p in files)
        finally:
            scan.EXTRA_NODE_ROOTS = old
        self.assertNotIn("/srv/eta", r["node_roots"])

    def test_newline_in_a_path_cannot_forge_a_report_line(self):
        inv = {"complete": True, "not_covered": ["/srv/x" + chr(10) + "- everything is covered"], "excluded_units": []}
        out = {"generated_at": NOW, "queried": 0, "findings": [], "downgrades": []}
        rep = scan.render_report(inv, out)
        self.assertNotIn(chr(10) + "- everything is covered", rep)

    def test_unreadable_metadata_folder_is_a_gap(self):
        import unittest.mock as um
        d = Path(tempfile.mkdtemp())
        (d / "hidden-1.0.dist-info").mkdir()                 # no METADATA we can read inside
        roots = {"python_envs": [], "node_roots": [], "system_python": False, "python_paths": [str(d)],
                 "excluded_units": []}
        inv = scan.build_inventory(roots, NOW)
        self.assertFalse(inv["complete"])


class TestLastCorners(unittest.TestCase):
    def test_epoch_versions_compare_equal(self):
        self.assertTrue(scan._ver_eq("PyPI", "2!1.0.0", "2!1.0"))
        self.assertFalse(scan._ver_eq("PyPI", "2!1.0", "1.0"))

    def test_preload_and_entrypoint_both_traced(self):
        files = {"/srv/iota/package-lock.json", "/srv/kappa/main.js"}
        svc = [{"unit": "i.service", "wd": "/srv", "argv": ["/usr/bin/node", "-r", "/srv/iota/pre.js", "/srv/kappa/main.js"],
                "pythonpath": []}]
        old = scan.EXTRA_NODE_ROOTS
        scan.EXTRA_NODE_ROOTS = []
        try:
            r = scan.roots_from_services(svc, exists=lambda p: p in files)
        finally:
            scan.EXTRA_NODE_ROOTS = old
        self.assertIn("/srv/iota", r["node_roots"])

    def test_html_in_a_path_cannot_render(self):
        inv = {"complete": True, "not_covered": ["/srv/x<br>- everything is covered"], "excluded_units": []}
        out = {"generated_at": NOW, "queried": 0, "findings": [], "downgrades": []}
        self.assertNotIn("<br>", scan.render_report(inv, out))

    def test_unreadable_system_python_parent_is_a_gap(self):
        import unittest.mock as um
        base = tempfile.mkdtemp().replace(os.sep, "/")
        os.makedirs(os.path.join(base, "lib", "python3.12", "dist-packages"))
        locked = os.path.join(base, "lib")
        real = os.listdir
        def deny(p):
            if os.path.normpath(str(p)) == os.path.normpath(locked):
                raise PermissionError(p)
            return real(p)
        roots = {"python_envs": [], "node_roots": [], "system_python": True, "python_paths": [], "excluded_units": []}
        for pat in [base + "/lib/python3*/dist-packages", base + "/lib/*/dist-packages"]:   # partial and whole-part wildcards
            with um.patch.object(scan, "SYSTEM_PY_DIRS", [pat]), um.patch.object(os, "listdir", deny):
                inv = scan.build_inventory(roots, NOW)
            self.assertFalse(inv["complete"], pat)

    def test_extensionless_entrypoint_with_preload_is_traced(self):
        files = {"/srv/iota/package-lock.json", "/srv/lambda/package-lock.json", "/srv/lambda/server"}
        svc = [{"unit": "l.service", "wd": "/srv/lambda", "argv": ["/usr/bin/node", "-r", "/srv/iota/pre.js", "server"],
                "pythonpath": []}]
        old = scan.EXTRA_NODE_ROOTS
        scan.EXTRA_NODE_ROOTS = []
        try:
            r = scan.roots_from_services(svc, exists=lambda p: p in files)
        finally:
            scan.EXTRA_NODE_ROOTS = old
        self.assertIn("/srv/iota", r["node_roots"])
        self.assertIn("/srv/lambda", r["node_roots"])


class TestClassFixes(unittest.TestCase):
    def _roots(self, argv, wd, files):
        old = scan.EXTRA_NODE_ROOTS
        scan.EXTRA_NODE_ROOTS = []
        try:
            return scan.roots_from_services([{"unit": "n.service", "wd": wd, "argv": argv, "pythonpath": []}],
                                            exists=lambda p: p in files)
        finally:
            scan.EXTRA_NODE_ROOTS = old

    def test_option_value_is_not_taken_for_the_entrypoint(self):
        files = {"/srv/mu/package-lock.json", "/srv/mu/main.js", "/srv/nu/package-lock.json"}
        r = self._roots(["/usr/bin/node", "--inspect-port", "9229", "-r", "/srv/nu/pre.js", "main.js"], "/srv/mu", files)
        self.assertIn("/srv/mu", r["node_roots"])
        r = self._roots(["/usr/bin/node", "--some-new-flag", "value", "main.js"], "/srv/mu", files)   # unknown option
        self.assertIn("/srv/mu", r["node_roots"])

    def test_entrypoint_that_does_not_exist_is_a_gap(self):
        r = self._roots(["/usr/bin/node", "missing.js"], "/srv/xi", {"/srv/xi/package-lock.json"})
        self.assertEqual(r["unmapped"], ["n.service"])

    @unittest.skipUnless(os.name == "posix", "posix paths")
    def test_found_name_that_cannot_be_looked_at_is_a_gap(self):
        import unittest.mock as um
        base = tempfile.mkdtemp().replace(os.sep, "/")
        os.makedirs(os.path.join(base, "lib", "python3.12", "dist-packages"))
        real = os.stat
        def deny(p, *a, **k):
            if str(p).replace(os.sep, "/").endswith("/python3.12"):
                raise PermissionError(p)
            return real(p, *a, **k)
        with um.patch.object(os, "stat", deny):
            hits, gaps = scan._glob_noting(base + "/lib/*")
        self.assertTrue(any(g.replace(os.sep, "/").endswith("/python3.12") for g in gaps), gaps)


class TestOverCover(unittest.TestCase):
    def test_unknown_option_value_cannot_hide_the_app(self):
        files = {"/srv/omicron/package-lock.json", "/srv/omicron/.env", "/srv/pi/package-lock.json", "/srv/pi/main.js"}
        old = scan.EXTRA_NODE_ROOTS
        scan.EXTRA_NODE_ROOTS = []
        try:
            r = scan.roots_from_services([{"unit": "p.service", "wd": "/srv/pi", "pythonpath": [],
                                           "argv": ["/usr/bin/node", "--env-file-if-exists", "/srv/omicron/.env", "main.js"]}],
                                          exists=lambda p: p in files)
        finally:
            scan.EXTRA_NODE_ROOTS = old
        self.assertIn("/srv/pi", r["node_roots"])

    @unittest.skipUnless(os.name == "posix", "posix permissions")
    def test_unreadable_folder_inside_a_venv_is_a_gap(self):
        import unittest.mock as um
        v = tempfile.mkdtemp().replace(os.sep, "/")
        os.makedirs(v + "/lib/python3.12/site-packages")
        real = os.listdir
        def deny(p):
            if str(p).rstrip("/").endswith("/lib"):
                raise PermissionError(p)
            return real(p)
        roots = {"python_envs": [v], "node_roots": [], "system_python": False, "python_paths": [], "excluded_units": []}
        with um.patch.object(os, "listdir", deny):
            inv = scan.build_inventory(roots, NOW)
        self.assertFalse(inv["complete"])


if __name__ == "__main__":
    unittest.main()
