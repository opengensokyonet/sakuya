#!/usr/bin/env python3
"""Compares the user-space instructions that sending and receiving a datagram
take in two revisions of this repository.

Usage: verification/instruction-count/compare.py [--base REV] [--head REV]
       [--threshold PERCENT] [--runs N] [--out DIR] [--summary FILE]

Each revision is unpacked and built on its own, with the toolchain of the head
and the lockfile of the revision. The program of this directory downloads a
short and a long answer over a network in memory under callgrind; what the
long one takes beyond the short one, divided by the datagrams that the server
sent beyond, leaves out the start and the handshake.

It exits with 1 when an end takes more than the threshold above the base,
unless a commit after the base says why on a line of its message:

    Instruction-count: REASON

The base is where the head left origin/main, unless --base names another. A
revision without this program is measured with the one of the head, built with
the nitori and kasen of the revision.
"""
import argparse
import json
import os
import re
import shutil
import statistics
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
PROGRAM = HERE.relative_to(ROOT)
SHORT, LONG = 1 << 20, 17 << 20
ENDS = {"server": "poll_server_side", "client": "poll_client_side"}
SENT = {end: f"datagrams from the {end}" for end in ENDS}


def git(*args):
    return subprocess.run(["git", *args], cwd=ROOT, check=True, text=True, stdout=subprocess.PIPE).stdout.strip()


def unpack(revision, tree):
    shutil.rmtree(tree, ignore_errors=True)
    tree.mkdir(parents=True)
    archive = subprocess.Popen(["git", "archive", revision], cwd=ROOT, stdout=subprocess.PIPE)
    # Files as old as the commit would pass for those an earlier run built.
    subprocess.run(["tar", "-x", "--touch", "-C", tree], stdin=archive.stdout, check=True)
    archive.stdout.close()
    if archive.wait():
        sys.exit(f"git archive {revision} failed")


def use_revisions_of(workspace, manifest):
    """Gives the Git dependencies in `manifest` the revisions in `workspace`."""
    revisions = dict(re.findall(r'git = "([^"]+)", rev = "([^"]+)"', workspace.read_text()))
    manifest.write_text(re.sub(r'git = "([^"]+)", rev = "([^"]+)"',
                               lambda match: f'git = "{match[1]}", rev = "{revisions[match[1]]}"',
                               manifest.read_text()))


def add_program(tree, source):
    """Puts the program into a revision that does not have it."""
    if not (tree / PROGRAM / "Cargo.toml").exists():
        print(f"{tree} has no {PROGRAM}: the one in {source} measures it", flush=True)
        shutil.copytree(source / PROGRAM, tree / PROGRAM, ignore=shutil.ignore_patterns("target", "Cargo.lock"))
        use_revisions_of(tree / "Cargo.toml", tree / PROGRAM / "Cargo.toml")


def build(tree, target, toolchain):
    """The program built with the packages in `tree`."""
    shutil.copy(tree / "Cargo.lock", tree / PROGRAM / "Cargo.lock")
    (tree / "rust-toolchain.toml").write_text(toolchain)
    subprocess.run(["cargo", "build", "--release"], cwd=tree / PROGRAM, check=True,
                   env={**os.environ, "CARGO_TARGET_DIR": str(target)})
    return target / "release/instruction-count"


def count(program, size, out):
    """What a download of `size` bytes takes: the instructions of each end, and
    the datagrams that each sent."""
    profile = out / f"callgrind-{size}"
    profile.unlink(missing_ok=True)
    run = subprocess.run(["valgrind", "-q", "--tool=callgrind", f"--callgrind-out-file={profile}", program, str(size)],
                         check=True, text=True, stdout=subprocess.PIPE)
    report = subprocess.run(["callgrind_annotate", "--inclusive=yes", "--auto=no", "--threshold=100", profile],
                            check=True, text=True, stdout=subprocess.PIPE).stdout
    found = {}
    for line in report.splitlines():
        match = re.match(r"\s*([\d,]+) \(", line)
        if not match:
            continue
        cost = int(match[1].replace(",", ""))
        for end, function in ENDS.items():
            if function in line:
                found[end] = max(found.get(end, 0), cost)
    if missing := ENDS.keys() - found.keys():
        sys.exit(f"callgrind names no {', '.join(sorted(missing))} in {profile}")
    sent = json.loads(run.stdout.splitlines()[-1])
    return {**found, **{SENT[end]: sent[f"{end}_datagrams"] for end in ENDS}}


def measure(program, runs, out):
    """The instructions of each end for each datagram of the answer, and the
    datagrams that each end sent, once for each run."""
    results = {name: [] for name in [*ENDS, *SENT.values()]}
    for _ in range(runs):
        short, long = (count(program, size, out) for size in (SHORT, LONG))
        beyond = {name: long[name] - short[name] for name in results}
        for name, values in results.items():
            values.append(beyond[name] / beyond[SENT["server"]] if name in ENDS else beyond[name])
    return results


def reasons(base, head):
    """The reasons that the commits after the base give for an increase."""
    # Not git's trailers: those are only the lines of the last paragraph.
    log = git("log", "--format=%h%x00%B%x01", f"{base}..{head}")
    return [f"{commit.strip()} {reason}" for commit, _, message in (entry.partition("\0") for entry in log.split("\1"))
            for reason in re.findall(r"^Instruction-count:[ \t]*(\S.*)$", message, re.MULTILINE)]


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--base", help="a commit (default: where the head left origin/main)")
    parser.add_argument("--head", default="HEAD", help="a commit; changes not committed are not measured")
    parser.add_argument("--threshold", type=float, default=2.0, help="percent (default: 2)")
    parser.add_argument("--runs", type=int, default=1, help="how often each is measured; the median counts")
    parser.add_argument("--out", type=Path, default=ROOT / "target/instruction-count")
    parser.add_argument("--summary", type=Path, help="a file to append the table to")
    args = parser.parse_args()

    head = git("rev-parse", "--verify", f"{args.head}^{{commit}}")
    base = git("rev-parse", "--verify", f"{args.base}^{{commit}}") if args.base else git("merge-base", "origin/main", head)
    toolchain = git("show", f"{head}:rust-toolchain.toml") + "\n"
    out = args.out.resolve()
    trees = {"head": out / "head/tree", "base": out / "base/tree"}
    unpack(head, trees["head"])
    unpack(base, trees["base"])
    add_program(trees["head"], ROOT)
    add_program(trees["base"], trees["head"])
    measured = {}
    for name, tree in trees.items():
        # A target directory for each: Cargo takes a package that another
        # checkout built for its own when its files are older.
        program = build(tree, out / name / "target", toolchain)
        measured[name] = measure(program, args.runs, out / name)

    failed, given = [], reasons(base, head)
    lines = [f"User-space instructions for each datagram of the server, {base[:12]} to {head[:12]}:", "",
             "| | base | head | change | range over the runs |", "| --- | --- | --- | --- | --- |"]
    for row in measured["base"]:
        before, after = (statistics.median(measured[name][row]) for name in ("base", "head"))
        change = (after / before - 1) * 100
        spread = max((max(v) - min(v)) / min(v) * 100 for v in (measured["base"][row], measured["head"][row]))
        label = f"instructions at the {row}" if row in ENDS else row
        lines.append(f"| {label} | {before:.0f} | {after:.0f} | {change:+.1f}% | {spread:.2f}% |")
        if row in ENDS and change > args.threshold:
            failed.append(row)
    if failed:
        verdict = f"More than {args.threshold:g}% above the base: {', '.join(failed)}."
        lines += ["", verdict, *(f"Reason given: {reason}" for reason in given)]
        if given and os.environ.get("GITHUB_ACTIONS"):
            print(f"::warning::{verdict} Not failed, because a commit gives a reason.")
    text = "\n".join(lines) + "\n"
    print(text)
    if args.summary:
        with args.summary.open("a") as summary:
            summary.write(text)
    sys.exit(bool(failed) and not given)


if __name__ == "__main__":
    main()
