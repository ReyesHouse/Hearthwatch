"""Run the regression kennel: every trick that ever fooled Hearthwatch must still be caught, and ordinary repos
must stay GREEN. Fixtures are inert text read from kennel.json; nothing is written to disk or run.

    python3 -I tests/run_kennel.py          table, exit 0 when every case gets its expected verdict
    python3 -I tests/run_kennel.py --json   the same as one JSON object (used by the release check)

The kennel file is checked too: it must have cases, unique ids and real verdict names, and every trick ("fox")
must expect RED and name the rule that catches it (a file that can't be read is the one fox that expects
INCOMPLETE). A malformed kennel fails; it can never pass by being empty.
"""
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.realpath(__file__))
INSTALLED = "--installed" in sys.argv[1:]          # test the hearthwatch pip installed (the release check does this)
if not INSTALLED:
    sys.path.insert(0, os.path.dirname(HERE))      # the checkout's own hearthwatch, even under python -I

import hearthwatch  # noqa: E402
from hearthwatch import __version__, check_repo as cr  # noqa: E402

if INSTALLED and os.path.realpath(hearthwatch.__file__).startswith(os.path.dirname(HERE) + os.sep):
    sys.exit("run_kennel --installed: hearthwatch was imported from the checkout, not the installed package")

KENNEL = os.path.join(HERE, "kennel.json")
VERDICTS = {"GREEN", "YELLOW", "RED", "INCOMPLETE"}


def problems(doc) -> list:
    """What is wrong with the kennel file itself."""
    out = []
    cases = doc.get("cases") if isinstance(doc, dict) else None
    if not isinstance(cases, list) or not cases:
        return ["the kennel has no cases"]
    ids = [c.get("id") for c in cases if isinstance(c, dict)]
    if len(ids) != len(cases) or len(set(ids)) != len(ids) or not all(isinstance(i, str) and i for i in ids):
        out.append("case ids must be unique non-empty strings")
    for c in cases:
        if not isinstance(c, dict):
            continue
        exp = c.get("expect")
        if not isinstance(exp, list) or not exp or not set(exp) <= VERDICTS:
            out.append(f"{c.get('id')}: expect must list real verdicts")
        if not isinstance(c.get("files"), dict) or not c["files"]:
            out.append(f"{c.get('id')}: no files")
        if c.get("kind") == "fox":
            if exp == ["INCOMPLETE"]:
                if not any(v is None for v in (c.get("files") or {}).values()):
                    out.append(f"{c.get('id')}: an INCOMPLETE fox must have an unreadable file")
            elif exp != ["RED"] or not c.get("rule"):
                out.append(f"{c.get('id')}: a fox must expect RED and name its rule")
    kinds = {c.get("kind") for c in cases if isinstance(c, dict)}
    if not {"fox", "benign"} <= kinds:
        out.append("the kennel needs both foxes and benign controls")
    return out


def run(path: str = KENNEL) -> dict:
    with open(path, "rb") as fh:
        raw = fh.read()
    doc = json.loads(raw)
    bad = problems(doc)
    results = []
    for case in (doc.get("cases") if not bad else []):
        src = [(p, None, "skipped: could not be read (kennel fixture)") if body is None else (p, body.encode("utf-8"), None)
               for p, body in case["files"].items()]
        res = cr.scan(src, allow=[], today="2030-06-01")
        rules = sorted({f["rule"] for f in res["findings"]})
        ok = res["verdict"] in case["expect"] and (not case.get("rule") or case["rule"] in rules)
        results.append({"id": case["id"], "kind": case["kind"], "expect": case["expect"], "rule": case.get("rule"),
                        "verdict": res["verdict"], "ok": ok, "rules": rules})
    failed = bad + [r["id"] for r in results if not r["ok"]]
    return {"kennel_sha256": hashlib.sha256(raw).hexdigest(), "hearthwatch": __version__, "installed": INSTALLED,
            "module_path": os.path.realpath(hearthwatch.__file__), "cases": len(results),
            "passed": sum(r["ok"] for r in results), "failed": failed, "results": results}


def main(argv: list) -> int:
    out = run()
    if "--json" in argv:
        print(json.dumps(out, sort_keys=True))
    else:
        for r in out["results"]:
            print(f"{'ok  ' if r['ok'] else 'FAIL'} {r['kind']:11} {r['id']:34} {r['verdict']:10} expect "
                  f"{'/'.join(r['expect'])}{' + ' + r['rule'] if r['rule'] else ''}")
        for p in out["failed"]:
            if p not in {r["id"] for r in out["results"]}:
                print(f"FAIL kennel: {p}")
        print(f"{out['passed']} of {out['cases']} cases as expected; kennel sha256 {out['kennel_sha256'][:16]}")
    return 0 if not out["failed"] and out["cases"] else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
