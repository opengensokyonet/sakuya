"""Black-box checks for check.sh with a small workspace and fake Cargo."""

import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path


FIRST = "sakuya_interop"
ALL = "workspace"
PACKAGES = ["sakuya_connection", FIRST, "sakuya_var_int"]
WHOLE_GROUPS = ["lint-per-package", "tests", "tests-all-features"]
# What the packages of the lint case depend on. Only the tests of the first use
# sakuya_connection, so sakuya_link, which uses that package, does without it.
DEPENDENCIES = {FIRST: [("sakuya_connection", "dev"), ("sakuya_var_int", None)],
                "sakuya_link": [(FIRST, None)]}


def fake_cargo():
    env = os.environ
    root = Path.cwd()
    target = Path(env.get("CARGO_TARGET_DIR", "target")).resolve()
    args = sys.argv[1:]
    if args[0] == "metadata":
        if env["CREATE_AT"] == "metadata":
            target.mkdir(exist_ok=True, parents=True)
            (target / ".rustc_info.json").touch()
        build = Path(env["PRIMARY"]) if env["CASE"] == "shared" else target
        names = env["MEMBERS"].split()
        print(json.dumps(dict(
            workspace_root=str(root), target_directory=str(target), build_directory=str(build),
            workspace_members=names, packages=[
                dict(id=n, name=n, manifest_path=str(root / "crates" / n / "Cargo.toml"))
                for n in names
            ],
            resolve=dict(nodes=[dict(id=n, deps=[
                dict(pkg=dep, dep_kinds=[dict(kind=kind)])
                for dep, kind in DEPENDENCIES.get(n, []) if dep in names
            ]) for n in names]),
        )))
        return

    jobs = env["CARGO_BUILD_JOBS"]
    threads = env["RUST_TEST_THREADS"]
    if args[0] != "clippy" or "--target" in args:
        if "--target" in args or "--doc" in args:
            with open("checks", "a") as log:
                print(*args, file=log)
        assert (jobs, threads, str(target)) == (env["TOTAL"], "7", env["PRIMARY"])
        return

    name = ALL if "--workspace" in args else args[args.index("-p") + 1]
    targets = "--all-targets" in args
    with open("calls", "a") as log:
        print(json.dumps([name, targets, jobs, threads, str(target)]), file=log)
    if env["CASE"] == "lint":
        with open("scopes", "a") as log:
            print(*args[2:-3], file=log)
        sys.exit(101 if " ".join(args[2:-3]) in env["FAIL"].split(",") else 0)
    if env["CASE"] == "groups":
        return
    scope = ["--workspace", "--all-targets", "--all-features"] if name == ALL else [
        "-p", name, *["--all-targets"] * targets
    ]
    assert args == ["clippy", "--locked", *scope, "--", "-D", "warnings"]
    print(f"diagnostic for {name}", file=sys.stderr)
    if name == FIRST:
        target.mkdir(exist_ok=True, parents=True)
        (target / ".seed").touch()
    elif env["CASE"] == "cancel":
        def terminated(signum, frame):
            Path(name + ".terminated").touch()
            sys.exit(128 + signum)

        signal.signal(signal.SIGTERM, terminated)
        marker = Path(name + ".ready")
        marker.write_text(str(os.getpgrp()))
        marker.rename(name)
        time.sleep(10)
    elif env["CASE"] == "parallel":
        assert (target / ".seed").exists()
        if name in (PACKAGES[0], ALL):
            # Neither Cargo process can finish before the other has started.
            peer = ALL if name == PACKAGES[0] else PACKAGES[0]
            deadline = time.monotonic() + 5
            Path(name).touch()
            while not Path(peer).exists():
                if time.monotonic() >= deadline:
                    sys.exit(f"{name} timed out waiting for {peer}")
                time.sleep(0.01)
    if {name, " ".join(scope)} & set(env["FAIL"].split(",")):
        sys.exit(101)


def fake_cp():
    args = sys.argv[1:]
    assert "--reflink=always" in args
    args.remove("--reflink=always")
    Path("copied").touch()
    subprocess.run([os.environ["REAL_CP"], *args], check=True)
    if os.environ["CASE"] == "copy failure":
        sys.exit(1)


class CheckScript(unittest.TestCase):
    def check(self, case, jobs="5", fail=(), *, create_at="metadata"):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            scripts = root / "scripts"
            shutil.copytree(Path(__file__).parent, scripts)
            for tool in ("cargo", "cp"):
                path = scripts / tool
                path.write_text(f"#!/usr/bin/env python3\nfrom test_check import fake_{tool}\nfake_{tool}()\n")
                path.chmod(0o755)
            workflows = root / ".github/workflows"
            workflows.mkdir(parents=True)
            shutil.copy(Path(__file__).parent.parent / ".github/workflows/ci.yml", workflows)
            names = [n for n in PACKAGES if n != FIRST or case != "missing"]
            if case == "lint":
                names.insert(2, "sakuya_link")
            (root / "Cargo.toml").write_text("[workspace.dependencies]\n")
            (root / "README.md").write_text("\n## Layout\n" + "".join(f"`crates/{n}`\n" for n in names))
            target = root / ("target" if case == "implicit" else "cold target")
            if case in ("hot", "alias") or create_at == "setup":
                target.mkdir()
            if case in ("hot", "alias"):
                (target / ".keep").write_text("original")
            env = dict(PATH=f"{scripts}:{os.environ['PATH']}", REAL_CP=shutil.which("cp"),
                       CASE=case, MEMBERS=" ".join(reversed(names)), FAIL=",".join(fail),
                       CARGO_INCREMENTAL="1" if case == "incremental" else "0",
                       TOTAL=jobs, CARGO_BUILD_JOBS=jobs, RUST_TEST_THREADS="7",
                       PRIMARY=str(target), CREATE_AT=create_at, TMPDIR=tmp)
            if case != "implicit":
                env["CARGO_TARGET_DIR"] = str(target)
            if case == "alias":
                env["CARGO_TARGET_DIR"] = str(root / "missing" / ".." / target.name)
            if case == "groups":
                self.groups(root, env)
                return
            if case == "lint":
                self.lint(root, env)
                return
            if case == "cancel":
                self.cancel(root, env)
                self.assertTrue((target / ".seed").exists())
                self.assertFalse(list(root.glob(".clippy.*")))
                return
            result = subprocess.run(["bash", "scripts/check.sh", *WHOLE_GROUPS], cwd=root, env=env,
                                    timeout=30, text=True, stdout=subprocess.PIPE,
                                    stderr=subprocess.STDOUT)
            out = result.stdout
            self.assertNotIn("Traceback", out)
            self.assertNotIn("timed out waiting", out)
            self.assertFalse(list(root.glob(".clippy.*")), out)
            self.assertEqual(result.returncode, int(bool(fail)), out)
            calls = [json.loads(line) for line in (root / "calls").read_text().splitlines()]
            self.assertEqual((root / "copied").exists(), case in ("parallel", "copy failure"), out)
            if case in ("hot", "alias"):
                self.assertEqual((target / ".keep").read_text(), "original")
            if case in ("parallel", "copy failure", "seed failure"):
                names.remove(FIRST)
                names.insert(0, FIRST)
            order = [c[0] for c in calls]
            self.assertEqual([c[:2] for c in calls if c[0] != ALL],
                             [[n, targets] for n in names for targets in (False, True)], out)
            self.assertEqual(order.count(ALL), 1, out)
            self.assertEqual(order[0], names[0], out)
            if case != "parallel":
                self.assertEqual(order[-1], ALL, out)
            for name, _, count, threads, directory in calls:
                self.assertEqual(out.count(f"diagnostic for {name}"), order.count(name), out)
                expected = (jobs, "7")
                if case == "parallel" and name != FIRST:
                    half = int(jobs) // 2
                    expected = (str(half if name == ALL else int(jobs) - half),) * 2
                self.assertEqual((count, threads), expected, out)
            if case == "parallel":
                paths = {n: Path(d) for n, _, _, _, d in calls}
                self.assertNotEqual(paths[ALL], paths[PACKAGES[0]])
                self.assertEqual(paths[PACKAGES[0]], paths[PACKAGES[-1]])
                self.assertEqual({p for p in paths.values() if p.exists()}, {target})
            labels = ["clippy per package", "clippy workspace, all features"]
            for label in labels:
                self.assertEqual(out.splitlines().count("== " + label), 1, out)
            self.assertLess(out.rindex("diagnostic for " + names[-1]), out.index("== " + labels[1]))
            self.assertLess(out.index("== " + labels[1]), out.index("diagnostic for " + ALL))
            if fail:
                failed = [labels[0]] if set(fail) - {ALL} else []
                if ALL in fail:
                    failed.append(labels[1])
                self.assertEqual(out.split("Failed items:\n")[-1].splitlines(),
                                 ["  " + label for label in failed], out)

    def cancel(self, root, env):
        with subprocess.Popen(["bash", "scripts/check.sh", *WHOLE_GROUPS], cwd=root, env=env,
                              start_new_session=True, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT) as proc:
            deadline = time.monotonic() + 5
            while not all((root / name).exists() for name in (ALL, PACKAGES[0])):
                if proc.poll() is not None or time.monotonic() >= deadline:
                    proc.terminate()
                    self.fail("Clippy workers failed to start")
                time.sleep(0.01)
            group = int((root / PACKAGES[0]).read_text())
            self.assertNotIn(group, (proc.pid, os.getpgrp()))
            self.assertEqual(os.getsid(group), proc.pid)
            os.killpg(group, signal.SIGSTOP)
            try:
                proc.send_signal(signal.SIGPIPE)
                output, _ = proc.communicate(timeout=5)
                self.assertEqual(proc.returncode, 141, output)
                deadline = time.monotonic() + 3
                for name in (ALL, PACKAGES[0]):
                    while not (root / (name + ".terminated")).exists():
                        if time.monotonic() >= deadline:
                            self.fail(f"{name} did not receive termination")
                        time.sleep(0.01)
            finally:
                try:
                    os.killpg(group, signal.SIGCONT)
                except ProcessLookupError:
                    pass

    def lint(self, root, env):
        workspace = "--workspace --all-targets"
        packages = ["-p sakuya_connection", f"-p {FIRST}", "-p sakuya_link",
                    "-p sakuya_link --all-targets", "-p sakuya_var_int",
                    "-p sakuya_var_int --all-targets"]
        labels = {workspace: "clippy workspace", workspace + " --all-features":
                  "clippy workspace, all features",
                  **{scope: "clippy libraries and programs" for scope in packages}}
        for fail in ("", *labels):
            with self.subTest(fail=fail):
                (root / "scopes").unlink(missing_ok=True)
                result = subprocess.run(["bash", "scripts/check.sh", "lint"], cwd=root,
                                        env={**env, "FAIL": fail}, timeout=30, text=True,
                                        stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
                out = result.stdout
                self.assertEqual(result.returncode, int(bool(fail)), out)
                self.assertEqual((root / "scopes").read_text().splitlines(),
                                 [workspace, *packages, workspace + " --all-features"], out)
                if fail:
                    self.assertEqual(out.split("Failed items:\n")[-1].splitlines(),
                                     ["  " + labels[fail]], out)

    def groups(self, root, env):
        def items(*groups):
            result = subprocess.run(["bash", "scripts/check.sh", *groups], cwd=root, env=env,
                                    timeout=30, text=True, stdout=subprocess.PIPE,
                                    stderr=subprocess.STDOUT)
            lines = result.stdout.splitlines()
            return result.returncode, [line for line in lines if line.startswith("== ")], lines

        for directory, name, source in [
            ("first", "one", "#![no_std]"),
            ("second", "two", '#![cfg_attr(\n    not(feature = "std"), no_std\n)]'),
            ("third", "three", "//! #![no_std]"),
        ]:
            package = root / "crates" / directory
            (package / "src").mkdir(parents=True)
            (package / "src/lib.rs").write_text(source)
            (package / "Cargo.toml").write_text(f'[package]\nname = "{name}"\n')
        status, everything, _ = items()
        self.assertEqual(status, 0)
        checks = []
        for name in ("one", "two"):
            scope = f"--locked -p {name} --target x86_64-unknown-none --no-default-features"
            checks.extend([f"build {scope}", f"clippy {scope} -- -D warnings"])
        checks.extend([
            "test --locked --no-fail-fast --workspace --doc",
            "test --locked -p sakuya_connection_defaults --no-default-features --doc",
        ])
        self.assertEqual((root / "checks").read_text().splitlines(), checks)
        parts = [items(group) for group in ("lint", "tests", "tests-all-features")]
        self.assertEqual([status for status, _, _ in parts], [0, 0, 0])
        self.assertEqual(sorted(item for _, part, _ in parts for item in part), sorted(everything))
        status, per_package, _ = items("lint-per-package")
        self.assertEqual(status, 0)
        lint = set(parts[0][1])
        self.assertEqual(set(per_package) - lint, {"== clippy per package"})
        self.assertEqual(lint - set(per_package),
                         {"== clippy workspace", "== clippy libraries and programs"})
        status, both, _ = items("lint", "lint-per-package")
        self.assertEqual(status, 0)
        self.assertEqual(sorted(both), sorted(lint | set(per_package)))
        self.assertEqual(items("tests", "typo")[:2], (2, []))

        status, common, _ = items("lint-common")
        self.assertEqual(status, 0)
        self.assertEqual(set(per_package) - set(common),
                         {"== clippy per package", "== clippy workspace, all features"})

        manifest = root / "crates/first/Cargo.toml"
        saved = manifest.read_text()
        manifest.unlink()
        status, _, lines = items("lint-common")
        self.assertEqual(status, 1)
        self.assertEqual(lines[-1], "  no_std package discovery")
        manifest.write_text(saved)

        # A workflow that leaves a group out fails every lint group.
        workflow = root / ".github/workflows/ci.yml"
        text = workflow.read_text()
        self.assertIn("          tests-2-of-3,\n", text)
        workflow.write_text(text.replace("          tests-2-of-3,\n", ""))
        for group in ("lint", "lint-per-package", "lint-common"):
            status, _, lines = items(group)
            self.assertEqual(status, 1)
            self.assertEqual(lines[lines.index("Failed items:") + 1:], ["  CI groups"])

    def test_groups(self):
        self.check("groups", "4")

    def test_lint(self):
        self.check("lint", "2")

    def test_interrupted_workers(self):
        self.check("cancel")

    def test_parallel(self):
        for stage in ("setup", "metadata", "clippy"):
            with self.subTest(create_at=stage):
                self.check("parallel", create_at=stage)
        self.check("parallel", "6", (ALL,))
        self.check("parallel", "8", (PACKAGES[0], ALL))
        for scope in (f"-p {PACKAGES[0]}", f"-p {PACKAGES[0]} --all-targets"):
            with self.subTest(fail=scope):
                self.check("parallel", fail=(scope,))

    def test_fallback(self):
        self.check("seed failure", fail=(FIRST,))
        for case in ("copy failure", "hot", "alias", "incremental", "implicit", "missing", "shared"):
            with self.subTest(case=case):
                self.check(case)
        self.check("small", "4")


if __name__ == "__main__":
    unittest.main()
