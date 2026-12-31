"""Black-box checks for the parts of check.sh, with a fake Cargo."""

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


SCRIPTS = Path(__file__).parent
# sakuya_new is a package that check_part.py does not know. All features change
# sakuya_qlog itself and sakuya_endpoint_v1 through its dependency on it.
DEFAULTS = "sakuya_connection_defaults"
PACKAGES = ["sakuya_connection", DEFAULTS, "sakuya_endpoint_v1", "sakuya_new", "sakuya_qlog",
            "sakuya_tool", "sakuya_wire"]
# It has only a program.
TOOL = "sakuya_tool"
DEPENDENCIES = {"sakuya_endpoint_v1": ["sakuya_qlog", "sakuya_wire"], "sakuya_new": ["sakuya_wire"]}
UNIFIED = "CARGO_RESOLVER_FEATURE_UNIFICATION"


def fake_cargo():
    args = sys.argv[1:]
    env = os.environ
    if args[0] == "metadata":
        print(json.dumps(dict(packages=[
            dict(id="path+" + n, name=n, targets=[dict(kind=["bin" if n == TOOL else "lib"])]) for n in PACKAGES])))
        return
    scope = [args[i + 1] for i, arg in enumerate(args) if arg == "-p"]
    if "--unit-graph" not in args:
        with open("calls", "a") as log:
            print(json.dumps([args, env.get(UNIFIED)]), file=log)
        raise SystemExit(101 if env.get("FAIL") in scope or "--doc" in args and scope == [TOOL] else 0)
    every = "--all-features" in args
    units, roots = [], []

    def add(name, mode):
        dependencies = [dict(index=add(d, "build"), extern_crate_name=d)
                        for d in DEPENDENCIES.get(name, [])]
        features = ["qlog"] if every and name == "sakuya_qlog" else []
        # Without the setting, a part lacks what the other packages turn on.
        # The setting itself could change what the whole workspace gets.
        if not scope and UNIFIED in env:
            features.append("changed")
        if scope and env.get(UNIFIED) != "workspace" or env.get("SPLIT") == name and scope:
            features.append("alone")
        units.append(dict(pkg_id="path+" + name, mode=mode, features=features,
                          dependencies=dependencies))
        return len(units) - 1

    for name in scope or PACKAGES:
        roots.append(add(name, args[0]))
    print(json.dumps(dict(version=1, units=units, roots=roots)))


class CheckParts(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        shutil.copytree(SCRIPTS, self.root / "scripts")
        cargo = self.root / "scripts/cargo"
        cargo.write_text("#!/usr/bin/env python3\nfrom test_check_part import fake_cargo\nfake_cargo()\n")
        cargo.chmod(0o755)

    def run_group(self, group, **env):
        (self.root / "calls").unlink(missing_ok=True)
        path = f"{self.root / 'scripts'}:{os.environ['PATH']}"
        clean = {k: v for k, v in os.environ.items() if k != UNIFIED}
        result = subprocess.run(["bash", "scripts/check.sh", group], cwd=self.root,
                                env={**clean, "PATH": path, **env}, timeout=30, text=True,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        calls = self.root / "calls"
        lines = calls.read_text().splitlines() if calls.exists() else []
        return result.returncode, [json.loads(line) for line in lines], result.stdout

    def packages(self, kind, parts, tail, unified="workspace"):
        """The packages of each part, from the Cargo commands that end in tail."""
        result = []
        isolated = 0
        for part in range(1, parts + 1):
            status, calls, out = self.run_group(f"{kind}-{part}-of-{parts}")
            self.assertEqual(status, 0, out)
            for args, setting in calls:
                if "--no-default-features" in args:
                    self.assertEqual(args, ["test", "--locked", "-p", DEFAULTS,
                                            "--no-default-features", "--doc"])
                    self.assertIsNone(setting)
                    isolated += 1
                    continue
                self.assertEqual(setting, unified, args)
                if args[-len(tail):] == tail:
                    result += [args[i + 1] for i, arg in enumerate(args) if arg == "-p"]
        self.assertEqual(isolated, int(kind == "tests"))
        return sorted(result)

    def test_every_package_is_in_one_part(self):
        deny = ["--", "-D", "warnings"]
        for parts in (1, 2, 3, 9):
            with self.subTest(parts=parts):
                self.assertEqual(self.packages("tests", parts, ["--all-targets"]), PACKAGES)
                self.assertEqual(self.packages("tests", parts, ["--doc"]),
                                 [name for name in PACKAGES if name != TOOL])
                self.assertEqual(self.packages("clippy-all-features", parts,
                                               ["--all-targets", "--all-features", *deny]), PACKAGES)
                self.assertEqual(self.packages("clippy-per-package", parts,
                                               ["--all-targets", *deny], None), PACKAGES)
                # Each package alone, once without its tests.
                self.assertEqual(self.packages("clippy-per-package", parts, deny, None),
                                 sorted(PACKAGES * 2))

    def test_all_features_run_the_tests_they_change(self):
        for parts in (1, 2, 3):
            self.assertEqual(self.packages("tests-all-features", parts,
                                           ["--all-targets", "--all-features"]),
                             ["sakuya_endpoint_v1", "sakuya_qlog"])

    def test_a_part_that_is_built_differently_fails(self):
        for kind in ("tests", "tests-all-features", "clippy-all-features"):
            with self.subTest(kind=kind):
                status, calls, out = self.run_group(kind + "-1-of-1", SPLIT="sakuya_qlog")
                self.assertEqual((status, calls), (1, []), out)
                self.assertIn("differently without the other packages", out)

    def test_failures_are_reported(self):
        status, _, out = self.run_group("tests-1-of-1", FAIL="sakuya_new")
        self.assertEqual(status, 1, out)
        self.assertEqual(re.findall("^  (.*)", out.split("Failed items:")[-1], re.M),
                         ["tests, part 1 of 1", "doctests, part 1 of 1"])

    def test_isolated_doctest_failure_is_reported(self):
        status, _, out = self.run_group("tests-1-of-1", FAIL=DEFAULTS)
        self.assertEqual(status, 1, out)
        self.assertEqual(out.split("Failed items:")[-1].splitlines()[-1],
                         "  doctests, defaults without features")

    def test_unknown_parts(self):
        for group in ("tests-0-of-3", "tests-4-of-3", "lint-1-of-2", "tests-1-of-3x"):
            status, calls, out = self.run_group(group)
            self.assertEqual((status, calls), (2, []), out)


if __name__ == "__main__":
    unittest.main()
