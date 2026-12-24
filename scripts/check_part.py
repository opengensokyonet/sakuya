"""Name the packages in one part of a group of check.sh.

Usage: check_part.py KIND PART PARTS

KIND is what the parts divide:
  packages            every workspace package
  clippy-all-features every workspace package, checked with all features
  tests               every workspace package, tested with default features
  doctests            the packages of the same part of tests that have a library;
                      `cargo test --doc` fails without one
  tests-all-features  the packages with a test that all features change

Every package is in exactly one part, also a package that WEIGHTS does not
name. Except for packages, Cargo runs on a part with the unstable setting that
unifies features over the whole workspace. Before it names the packages, this
script compares what Cargo would build for them with what plain
`cargo --workspace` would build, and fails if a target is missing or built
differently.
"""

import json
import os
import subprocess
import sys

# Roughly the share of the compile time, in percent, on a runner: between what
# Clippy and what the tests took in three runs of 2026-12-24. Other packages
# count as OTHER. Wrong numbers only make the parts uneven.
WEIGHTS = {
    "sakuya_connection": 17,
    "sakuya_connection_multipath": 15,
    "sakuya_endpoint_v1": 15,
    "sakuya_connection_datagram": 10,
    "sakuya_test_support": 7,
    "sakuya_connection_v2": 6,
    "sakuya_interop": 6,
    "sakuya_connection_handshake": 5,
    "sakuya_connection_reset_stream_at": 5,
    "sakuya_connection_address_discovery": 4,
    "sakuya_connection_keep_alive": 2,
    "sakuya_connection_version_negotiation": 2,
    "sakuya_connection_defaults": 1,
    "sakuya_sync_std": 1,
}
OTHER = 0.1

ALL_FEATURES = ["--all-features"]
# The kinds of targets that are no library.
OTHER_TARGETS = {"bin", "bench", "custom-build", "example", "test"}


UNIFICATION = "CARGO_RESOLVER_FEATURE_UNIFICATION"


def cargo(*args, **settings):
    env = {name: value for name, value in os.environ.items() if name != UNIFICATION}
    return json.loads(subprocess.run(["cargo", *args], env={**env, **settings}, check=True,
                                     stdout=subprocess.PIPE).stdout)


def members():
    return cargo("metadata", "--locked", "--no-deps", "--format-version", "1")["packages"]


def targets(names, command, *scope, unify=()):
    """What Cargo builds of the workspace packages, with everything it is built from."""
    settings = {UNIFICATION: "workspace"} if unify else {}
    graph = cargo(command, "--locked", *unify, "-Zunstable-options", "--unit-graph", *scope,
                  **settings)
    units = graph["units"]
    known = {}

    def describe(index):
        if index not in known:
            unit = dict(units[index])
            dependencies = [{**dependency, "index": describe(dependency["index"])}
                            for dependency in unit.pop("dependencies")]
            dependencies.sort(key=lambda dependency: json.dumps(dependency, sort_keys=True))
            text = json.dumps([unit, dependencies], sort_keys=True)
            known[index] = numbers.setdefault(text, len(numbers))
        return known[index]

    return {(names[units[root]["pkg_id"]], describe(root)) for root in graph["roots"]}


# The same text has the same number in every graph.
numbers = {}


def split(packages, parts):
    """Give each package, the heaviest first, to the part with the least so far."""
    loads = [0] * parts
    result = [[] for _ in range(parts)]
    for package in sorted(packages, key=lambda name: (-WEIGHTS.get(name, OTHER), name)):
        part = loads.index(min(loads))
        loads[part] += WEIGHTS.get(package, OTHER)
        result[part].append(package)
    return [sorted(part) for part in result]


def select(kind, part, parts):
    packages = members()
    names = {package["id"]: package["name"] for package in packages}
    if kind == "packages":
        return split(names.values(), parts)[part - 1]
    command = "check" if kind == "clippy-all-features" else "test"
    what = ["--doc"] if kind == "doctests" else ["--all-targets"]
    if kind.endswith("all-features"):
        what += ALL_FEATURES
    whole = targets(names, command, "--workspace", *what)
    divided = set(names.values())
    if kind == "tests-all-features":
        divided = {name for name, _ in whole - targets(names, command, "--workspace", "--all-targets")}
    chosen = split(divided, parts)[part - 1]
    if kind == "doctests":
        libraries = {package["name"] for package in packages for target in package["targets"]
                     if OTHER_TARGETS.isdisjoint(target["kind"])}
        chosen = [name for name in chosen if name in libraries]
    if chosen:
        scope = [arg for package in chosen for arg in ("-p", package)]
        expected = {target for target in whole if target[0] in chosen}
        if targets(names, command, *scope, *what, unify=["-Zfeature-unification"]) != expected:
            sys.exit(f"Cargo builds {', '.join(chosen)} differently without the other packages")
    return chosen


if __name__ == "__main__":
    kind, part, parts = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
    if kind not in ("packages", "clippy-all-features", "tests", "doctests", "tests-all-features"):
        sys.exit(f"unknown kind: {kind}")
    if not 1 <= part <= parts:
        sys.exit(f"there is no part {part} of {parts}")
    print("\n".join(select(kind, part, parts)))
