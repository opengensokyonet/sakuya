#!/usr/bin/env python3
"""List workspace packages whose library root declares no_std, one per line."""

import re
import tomllib
from pathlib import Path


DECLARATION = re.compile(
    r"^\s*#!\[\s*(?:no_std|cfg_attr\s*\([^\]]*?,\s*no_std\s*(?:,[^\]]*)?\))\s*\]",
    re.MULTILINE,
)


def member_manifests(root: Path) -> list[Path]:
    workspace_manifest = root / "Cargo.toml"
    if workspace_manifest.exists():
        with workspace_manifest.open("rb") as file:
            data = tomllib.load(file)
        members = data.get("workspace", {}).get("members")
        if members:
            manifests = []
            seen = set()
            for pattern in members:
                for entry in sorted(root.glob(pattern)):
                    manifest = entry / "Cargo.toml"
                    if manifest not in seen:
                        seen.add(manifest)
                        manifests.append(manifest)
            return sorted(manifests)
    return sorted(lib.parent.parent / "Cargo.toml" for lib in root.glob("crates/*/src/lib.rs"))


def main():
    root = Path(__file__).resolve().parent.parent
    names = []
    for manifest in member_manifests(root):
        with manifest.open("rb") as file:
            data = tomllib.load(file)
        lib_rel = data.get("lib", {}).get("path", "src/lib.rs")
        lib = manifest.parent / lib_rel
        if lib.exists() and DECLARATION.search(lib.read_text()):
            names.append(data["package"]["name"])
    for name in sorted(names):
        print(name)


if __name__ == "__main__":
    main()
