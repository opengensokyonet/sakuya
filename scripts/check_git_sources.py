"""Check that every Git dependency is locked to its declared source and revision.

Reads the output of `cargo metadata --locked --format-version 1` (with
dependencies) from standard input (or from the file named by the first
argument), and runs from the repository root.

Every `[workspace.dependencies]` entry with `git` declares a repository and,
with `rev`, its revision, the same one for all entries of a repository. Every
package in the metadata from such a repository (transitive packages such as
`snafu-derive` included) must have the source `git+<URL>?rev=<rev>#<rev>`, and
every declared Git dependency must appear in the metadata.

The packages under `verification/` are not in the workspace, so the metadata does
not have them. Every Git dependency in their manifests must have the declared
revision if its repository is declared, and a full commit hash as `rev` if not.

A URL names the same repository with and without a final `/` or `.git`.
"""

import json
import os
import re
import sys
import tomllib
from pathlib import Path


def repository(url):
    """The URL without the endings that do not change which repository it names."""
    return url.rstrip("/").removesuffix(".git")


def git_dependencies(table):
    """Every dependency with a Git source in a manifest, as (name, specification)."""
    for key, value in table.items():
        if isinstance(value, dict):
            if isinstance(value.get("git"), str):
                yield value.get("package", key), value
            else:
                yield from git_dependencies(value)


def verification_manifests():
    """The manifests under `verification/`, without what is built or copied there."""
    for directory, subdirectories, files in os.walk("verification"):
        subdirectories[:] = sorted(set(subdirectories) - {"target", "vendor"})
        if "Cargo.toml" in files:
            yield Path(directory, "Cargo.toml")


def main():
    dependencies = tomllib.loads(Path("Cargo.toml").read_text())["workspace"]["dependencies"]
    text = Path(sys.argv[1]).read_text() if len(sys.argv) > 1 else sys.stdin.read()
    packages = json.loads(text)["packages"]

    errors = []
    declared = dict(git_dependencies(dependencies))
    # The first entry of each repository; the others must agree with it.
    sources = {}
    for name, spec in declared.items():
        if "rev" not in spec:
            errors.append(f"{name}: declared Git dependency has no rev")
            continue
        first = sources.setdefault(repository(spec["git"]), spec)
        if (spec["git"], spec["rev"]) != (first["git"], first["rev"]):
            errors.append(f'{name}: {spec["git"]} at {spec["rev"]}, another entry has {first["git"]} at {first["rev"]}')
    for package in packages:
        source = package.get("source") or ""
        if not source.startswith("git+"):
            continue
        spec = sources.get(repository(re.split("[?#]", source.removeprefix("git+"))[0]))
        if spec is None:
            continue
        expected = f'git+{spec["git"]}?rev={spec["rev"]}#{spec["rev"]}'
        if source != expected:
            errors.append(f'{package["name"]}: source {source}, expected {expected}')
    names = {package["name"] for package in packages}
    for name in declared:
        if name not in names:
            errors.append(f"{name}: declared Git dependency is not in the metadata")
    for manifest in verification_manifests():
        for name, spec in git_dependencies(tomllib.loads(manifest.read_text())):
            revision = spec.get("rev")
            source = sources.get(repository(spec["git"]))
            if source is not None and revision != source["rev"]:
                errors.append(f'{manifest}: {name} has revision {revision}, expected {source["rev"]}')
            elif source is None and not re.fullmatch("[0-9a-f]{40}", revision or ""):
                errors.append(f"{manifest}: {name} has revision {revision}, expected a full commit hash")
    for error in errors:
        print(error)
    if errors:
        sys.exit(1)
    print(f"{len(declared)} Git dependencies from {len(sources)} sources checked")


main()
