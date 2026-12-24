"""Name the packages in one part of a group of check.sh.

Usage: check_part.py KIND PART PARTS

KIND is what the parts divide:
  packages            every workspace package
  clippy-all-features every workspace package, checked with all features
  tests               every workspace package, tested with default features
  tests-all-features  the packages with a test that all features change

Every package is in exactly one part, also a package that WEIGHTS does not
name. The last three kinds are run with the features unified over the whole
workspace, as `cargo --workspace` does. Before it names the packages, this
script compares what Cargo would build for them with what it would build for
the whole workspace, and fails if a target is missing or built differently.
"""

import json
import os
import subprocess
import sys

# Roughly the share of the compile time, in percent, on a runner. Other
# packages count as OTHER. Wrong numbers only make the parts uneven.
WEIGHTS = {
    "sakuya_connection": 30,
    "sakuya_connection_multipath": 16,
    "sakuya_endpoint_v1": 14,
    "sakuya_connection_datagram": 9,
    "sakuya_connection_v2": 8,
    "sakuya_test_support": 8,
    "sakuya_connection_reset_stream_at": 7,
    "sakuya_connection_address_discovery": 5,
    "sakuya_connection_handshake": 4,
    "sakuya_connection_version_negotiation": 3,
    "sakuya_interop": 3,
    "sakuya_connection_keep_alive": 2,
    "sakuya_sync_std": 1,
}
OTHER = 0.1

ALL_FEATURES = ["--all-features"]


def cargo(*args, **env):
    return json.loads(subprocess.run(["cargo", *args], env={**os.environ, **env}, check=True,
                                     stdout=subprocess.PIPE).stdout)


def members():
    metadata = cargo("metadata", "--locked", "--no-deps", "--format-version", "1")
    return {package["id"]: package["name"] for package in metadata["packages"]}


def targets(names, command, *scope):
    """What Cargo builds of the workspace packages, with everything it is built from."""
    graph = cargo(command, "--locked", "-Zfeature-unification", "-Zunstable-options",
                  "--unit-graph", *scope, "--all-targets",
                  CARGO_RESOLVER_FEATURE_UNIFICATION="workspace")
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
    names = members()
    if kind == "packages":
        return split(names.values(), parts)[part - 1]
    command = "check" if kind == "clippy-all-features" else "test"
    features = [] if kind == "tests" else ALL_FEATURES
    whole = targets(names, command, "--workspace", *features)
    packages = set(names.values())
    if kind == "tests-all-features":
        changed = whole - targets(names, command, "--workspace")
        packages = {package for package, _ in changed}
    chosen = split(packages, parts)[part - 1]
    if chosen:
        scope = [arg for package in chosen for arg in ("-p", package)]
        expected = {target for target in whole if target[0] in chosen}
        if targets(names, command, *scope, *features) != expected:
            sys.exit(f"Cargo builds {', '.join(chosen)} differently without the other packages")
    return chosen


if __name__ == "__main__":
    kind, part, parts = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
    if kind not in ("packages", "clippy-all-features", "tests", "tests-all-features"):
        sys.exit(f"unknown kind: {kind}")
    if not 1 <= part <= parts:
        sys.exit(f"there is no part {part} of {parts}")
    print("\n".join(select(kind, part, parts)))
