#!/usr/bin/env bash
# The checks of this repository; CI and the README both run this script.
#
# Usage: scripts/check.sh [GROUP]...
#
# The groups:
#   lint                items 1 to 6, 8 to 10 and 14
#   lint-per-package    items 1 to 4, 7 to 10 and 14
#   tests               items 11 and 13
#   tests-all-features  item 12
# Without arguments lint, tests and tests-all-features run.
#
# CI runs the groups in ci_groups below, each in a job of its own, because one
# hosted runner has neither the time nor the memory for all of them. Together
# they check what lint-per-package, tests and tests-all-features check:
#   lint-common                 items 1 to 4, 9, 10 and 14
#   clippy-per-package-K-of-N   item 7 for the packages of part K
#   clippy-all-features-K-of-N  item 8 for the packages of part K
#   tests-K-of-N                items 11 and 13 for the packages of part K
#   tests-all-features-K-of-N   item 12 for part K of the packages whose tests
#                               all features change; Cargo would build the
#                               other tests exactly as for item 11
# scripts/check_part.py divides the packages. It also makes sure that Cargo
# builds a part with the features it has in the whole workspace.
#
# The two lint groups differ in what they compile more than once. Cargo turns
# on the features that any checked target asks for, so a missing feature in a
# manifest shows only when nothing else checked with it asks for that feature.
#   lint checks the libraries and programs of each package alone, but the
#     tests, examples and benches of a package that uses sakuya_connection only
#     with the whole workspace. It misses a feature that such a target needs
#     and its package does not ask for, if another package does.
#   lint-per-package checks the libraries and programs of each package alone
#     and then all its targets, and finds that. It checks sakuya_connection
#     about twice as often.
#
# Every item prints "== <name>", runs, and prints "ok" or "FAILED (exit N)".
# A failed item does not stop the others; the failed items are listed at the
# end and make the script exit 1. Only the parallel workspace
# Clippy output is buffered, so the two reports stay separate.
#
# Items:
#   1. rustfmt                  cargo fmt --all --check
#   2. Git dependency sources   scripts/check_git_sources.py on `cargo metadata --locked`
#   3. README Layout            scripts/check_readme_layout.py on `cargo metadata --locked --no-deps`
#   4. CI groups                .github/workflows/ci.yml runs the groups named above
#   5. clippy workspace         cargo clippy --locked --workspace --all-targets -- -D warnings
#   6. clippy libraries         cargo clippy --locked -p <package> -- -D warnings, each workspace package, and
#      and programs             again with --all-targets if neither it nor its tests use sakuya_connection
#   7. clippy per package       cargo clippy --locked -p <package> -- -D warnings, each workspace package, and
#                               again with --all-targets
#   8. clippy, all features     cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
#   9. no_std build             cargo build --locked -p <package> --target x86_64-unknown-none --no-default-features
#  10. no_std clippy            cargo clippy --locked -p <package> --target x86_64-unknown-none --no-default-features -- -D warnings
#  11. tests                    cargo test --locked --no-fail-fast --workspace --all-targets
#  12. tests, all features      cargo test --locked --no-fail-fast --workspace --all-targets --all-features
#  13. doctests                 cargo test --locked --no-fail-fast --workspace --doc
#                               and sakuya_connection_defaults alone with --no-default-features --doc
#  14. documentation            RUSTDOCFLAGS="-D warnings" cargo doc --locked --workspace --all-features --no-deps
#
# Environment variables such as CARGO_NET_OFFLINE, CARGO_BUILD_JOBS,
# RUST_TEST_THREADS, CARGO_TARGET_DIR and RUSTFLAGS are read by cargo itself.
# scripts/no_std_packages.py finds the packages for items 9 and 10.
# rust-toolchain.toml installs the target x86_64-unknown-none.

set -u
cd "$(dirname "${BASH_SOURCE[0]}")/.."

all_groups=(lint lint-per-package tests tests-all-features lint-common)
# How many parts CI makes of each group that it divides.
ci_parts=(clippy-per-package=3 clippy-all-features=2 tests=3 tests-all-features=2)
ci_groups=(lint-common)
for entry in "${ci_parts[@]}"; do
  for ((part = 1; part <= ${entry#*=}; part++)); do
    ci_groups+=("${entry%=*}-$part-of-${entry#*=}")
  done
done
part_pattern='^(clippy-per-package|clippy-all-features|tests|tests-all-features)-([1-9])-of-([1-9])$'
groups=("$@")
if [ "$#" -eq 0 ]; then
  groups=(lint tests tests-all-features)
fi
for group in "${groups[@]}"; do
  if [[ " ${all_groups[*]} " != *" $group "* ]] &&
     ! [[ $group =~ $part_pattern && ${BASH_REMATCH[2]} -le ${BASH_REMATCH[3]} ]]; then
    echo "unknown group: $group (the groups are: ${all_groups[*]}, and the parts ${ci_groups[*]:1})" >&2
    exit 2
  fi
done

wants() {
  [[ " ${groups[*]} " == *" $1 "* ]]
}

failed=()

run() {
  local name=$1
  shift
  echo "== $name"
  "$@"
  local status=$?
  if [ "$status" -eq 0 ]; then
    echo "ok"
  else
    echo "FAILED (exit $status)"
    failed+=("$name")
  fi
}

git_sources() {
  cargo metadata --locked --format-version 1 | python3 -I scripts/check_git_sources.py
}

readme_layout() {
  cargo metadata --locked --no-deps --format-version 1 | python3 -I scripts/check_readme_layout.py
}

# A group that the workflow does not name would silently not run in CI.
workflow_groups() {
  local list
  printf -v list '%s,' "${ci_groups[@]}"
  sed 's/#.*//' .github/workflows/ci.yml | tr -d ' \n' | grep -qF "group:[${list%,}]" && return
  echo ".github/workflows/ci.yml does not list the groups [${list%,}]"
  return 1
}

# Test this before even rustfmt or metadata can populate the target directory.
# Only lint-per-package uses it, and lint would fill the directory first.
cold_target=
# Bash 5 provides wait -f, which waits for termination even with job control.
if wants lint-per-package && ! wants lint && [[ ${BASH_VERSINFO[0]} -ge 5 && ${CARGO_INCREMENTAL-} == 0 && -n ${CARGO_TARGET_DIR-} &&
      ${CARGO_BUILD_JOBS-} =~ ^[1-9][0-9]*$ ]]; then
  cold_target=$(python3 -I -c '
import os
from pathlib import Path
path = Path(os.environ["CARGO_TARGET_DIR"])
try:
    target = path.resolve()
    if (5 <= int(os.environ["CARGO_BUILD_JOBS"]) <= 2**31 - 1
            and "\n" not in str(target) and not path.is_symlink()
            and (not target.exists() or not any(target.iterdir()))):
        print(target)
except (OSError, RuntimeError, ValueError):
    pass
')
fi

# A separate build-dir can make two target directories share artifacts.
isolated_target() (
  set -o pipefail
  cargo metadata --locked --no-deps --format-version 1 | python3 -I -c '
import json, os, sys
from pathlib import Path
metadata = json.load(sys.stdin)
target = Path(os.environ["CARGO_TARGET_DIR"]).resolve()
sys.exit(not all(metadata.get(key) and Path(metadata[key]).resolve() == target
                 for key in ("target_directory", "build_directory")))
'
)

# With --all-targets the dev-dependencies turn on features for the library too,
# so the library is also checked without them.
clippy_packages() {
  local package status=0
  for package in "$@"; do
    echo "-- clippy $package"
    cargo clippy --locked -p "$package" -- -D warnings || status=1
    cargo clippy --locked -p "$package" --all-targets -- -D warnings || status=1
  done
  return "$status"
}

clippy_workspace() {
  cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
}

# Each package with "all" if its library, programs, tests, examples and benches
# do without sakuya_connection, whose repeated checks cost the most.
package_scopes() (
  set -o pipefail
  cargo metadata --locked --format-version 1 | python3 -I -c '
import json, sys
metadata = json.load(sys.stdin)
members = set(metadata["workspace_members"])
names = {package["id"]: package["name"] for package in metadata["packages"]}
nodes = {node["id"]: node["deps"] for node in metadata["resolve"]["nodes"]}
def uses(root):
    seen, stack = {root}, [root]
    while stack:
        package = stack.pop()
        if names[package] == "sakuya_connection":
            return True
        for dep in nodes[package]:
            # Only the dev-dependencies of the checked package itself count.
            if package != root and all(kind["kind"] == "dev" for kind in dep["dep_kinds"]):
                continue
            if dep["pkg"] not in seen:
                seen.add(dep["pkg"])
                stack.append(dep["pkg"])
    return False
for package in sorted(members, key=names.get):
    print(names[package], "alone" if uses(package) else "all")
'
)

clippy_libraries() {
  local scopes package scope status=0
  scopes=$(package_scopes) || return 1
  while read -r package scope; do
    echo "-- clippy $package"
    cargo clippy --locked -p "$package" -- -D warnings || status=1
    if [[ $scope == all ]]; then
      cargo clippy --locked -p "$package" --all-targets -- -D warnings || status=1
    fi
  done <<<"$scopes"
  return "$status"
}

# Keep the copy and its log in a private sibling of the caller's target.
scratch=
workspace_pid=
packages_pid=

cleanup_clippy() {
  # An early exit (including a closed output pipe) must not leave a worker
  # using the copy. Each worker owns a process group, which may be stopped.
  trap '' HUP INT TERM PIPE
  local pid
  for pid in "$packages_pid" "$workspace_pid"; do
    if [[ -n $pid ]]; then
      kill -TERM -- "-$pid" 2>/dev/null || true
      kill -CONT -- "-$pid" 2>/dev/null || true
    fi
  done
  for pid in "$packages_pid" "$workspace_pid"; do
    if [[ -n $pid ]]; then
      wait -f "$pid" 2>/dev/null || true
    fi
  done
  if [[ -n $scratch ]]; then
    rm -rf -- "$scratch" || failed+=("Clippy temporary directory cleanup")
    scratch=
  fi
  trap - EXIT HUP INT TERM PIPE
}

clippy_per_package() {
  local packages package status=0 seed=false
  local all=() remaining=()
  packages=$(cargo metadata --locked --no-deps --format-version 1 \
    | python3 -I -c 'import json, sys; print("\n".join(sorted(p["name"] for p in json.load(sys.stdin)["packages"])))') || return 1
  while IFS= read -r package; do
    all+=("$package")
    if [[ $package == sakuya_interop ]]; then
      seed=true
    else
      remaining+=("$package")
    fi
  done <<<"$packages"
  if [[ -z $cold_target ]] || ! $seed || ! isolated_target; then
    clippy_packages "${all[@]}"
    return
  fi

  # Metadata can leave even the target's parent missing.
  trap cleanup_clippy EXIT
  trap 'exit 129' HUP
  trap 'exit 130' INT
  trap 'exit 141' PIPE
  trap 'exit 143' TERM
  if ! mkdir -p -- "$cold_target" ||
     ! scratch=$(mktemp -d "${cold_target%/*}/.clippy.XXXXXXXX") ||
     ! CARGO_TARGET_DIR="$scratch/target" isolated_target; then
    cleanup_clippy
    clippy_packages "${all[@]}"
    return
  fi

  # Only copy a successful, idle build. Never retry the seed on fallback.
  clippy_packages sakuya_interop || status=1
  if (( status )) || ! cp -a --reflink=always -- "$cold_target/." "$scratch/target"; then
    cleanup_clippy
    clippy_packages "${remaining[@]}" || status=1
    return "$status"
  fi

  local full=$((CARGO_BUILD_JOBS / 2)) defaults=$(((CARGO_BUILD_JOBS + 1) / 2))
  echo "-- parallel Clippy: $defaults jobs per package, $full jobs for the workspace"
  set -m
  CARGO_TARGET_DIR="$scratch/target" CARGO_BUILD_JOBS=$full RUST_TEST_THREADS=$full \
    clippy_workspace >"$scratch/workspace.log" 2>&1 &
  workspace_pid=$!
  CARGO_BUILD_JOBS=$defaults RUST_TEST_THREADS=$defaults clippy_packages "${remaining[@]}" &
  packages_pid=$!
  wait -f "$packages_pid"
  status=$?
  packages_pid=
  return "$status"
}

workspace_result() {
  if [[ -z $workspace_pid ]]; then
    clippy_workspace
    return
  fi
  wait -f "$workspace_pid"
  local status=$?
  workspace_pid=
  set +m
  cat "$scratch/workspace.log" || status=1
  cleanup_clippy
  return "$status"
}

# The packages of the part that runs now, as arguments for cargo.
part_packages=()
part_scope=()

select_part() {
  local packages package
  part_packages=()
  part_scope=()
  packages=$(python3 -I scripts/check_part.py "$@") || return 1
  while IFS= read -r package; do
    [[ -n $package ]] || continue
    part_packages+=("$package")
    part_scope+=(-p "$package")
  done <<<"$packages"
  echo "-- packages: ${part_packages[*]:-none}"
}

# Runs cargo on the packages of the part, with the features that the whole
# workspace gives them.
cargo_part() {
  local command=$1
  shift
  [[ ${#part_scope[@]} -gt 0 ]] || return 0
  CARGO_RESOLVER_FEATURE_UNIFICATION=workspace \
    cargo "$command" --locked -Zfeature-unification "${part_scope[@]}" "$@"
}

clippy_per_package_part() {
  select_part packages "$@" && clippy_packages "${part_packages[@]}"
}

clippy_all_features_part() {
  select_part clippy-all-features "$@" &&
    cargo_part clippy --all-targets --all-features -- -D warnings
}

tests_part() {
  select_part tests "$@" && cargo_part test --no-fail-fast --all-targets
}

doctests_part() {
  select_part doctests "$@" && cargo_part test --no-fail-fast --doc
}

tests_all_features_part() {
  select_part tests-all-features "$@" && cargo_part test --no-fail-fast --all-targets --all-features
}

# Run independently of workspace feature unification, including in split CI.
defaults_doctests() {
  run "doctests, defaults without features" cargo test --locked -p sakuya_connection_defaults --no-default-features --doc
}

documentation() {
  RUSTDOCFLAGS="-D warnings" cargo doc --locked --workspace --all-features --no-deps
}

if wants lint || wants lint-per-package || wants lint-common; then
  run "rustfmt" cargo fmt --all --check
  run "Git dependency sources" git_sources
  run "README Layout" readme_layout
  run "CI groups" workflow_groups
fi
if wants lint || wants lint-per-package; then
  if wants lint; then
    run "clippy workspace" cargo clippy --locked --workspace --all-targets -- -D warnings
    run "clippy libraries and programs" clippy_libraries
  fi
  if wants lint-per-package; then
    run "clippy per package" clippy_per_package
  fi
  run "clippy workspace, all features" workspace_result
fi
if wants lint || wants lint-per-package || wants lint-common; then
  if packages=$(python3 -I scripts/no_std_packages.py); then
    while IFS= read -r package; do
      [[ -n $package ]] || continue
      scope=(-p "$package" --target x86_64-unknown-none --no-default-features)
      run "no_std build: $package" cargo build --locked "${scope[@]}"
      run "no_std clippy: $package" cargo clippy --locked "${scope[@]}" -- -D warnings
    done <<<"$packages"
  else
    failed+=("no_std package discovery")
  fi
fi
if wants tests; then
  run "tests" cargo test --locked --no-fail-fast --workspace --all-targets
fi
if wants tests-all-features; then
  run "tests, all features" cargo test --locked --no-fail-fast --workspace --all-targets --all-features
fi
if wants tests; then
  run "doctests" cargo test --locked --no-fail-fast --workspace --doc
  defaults_doctests
fi
if wants lint || wants lint-per-package || wants lint-common; then
  run "documentation" documentation
fi
for group in "${groups[@]}"; do
  [[ $group =~ $part_pattern ]] || continue
  part=("${BASH_REMATCH[2]}" "${BASH_REMATCH[3]}")
  case ${BASH_REMATCH[1]} in
    clippy-per-package) run "clippy per package, part ${part[0]} of ${part[1]}" clippy_per_package_part "${part[@]}" ;;
    clippy-all-features) run "clippy, all features, part ${part[0]} of ${part[1]}" clippy_all_features_part "${part[@]}" ;;
    tests)
      run "tests, part ${part[0]} of ${part[1]}" tests_part "${part[@]}"
      run "doctests, part ${part[0]} of ${part[1]}" doctests_part "${part[@]}"
      if ! wants tests && [[ " ${part_packages[*]} " == *" sakuya_connection_defaults "* ]]; then
        defaults_doctests
      fi
      ;;
    tests-all-features) run "tests, all features, part ${part[0]} of ${part[1]}" tests_all_features_part "${part[@]}" ;;
  esac
done

echo
if [ "${#failed[@]}" -gt 0 ]; then
  echo "Failed items:"
  printf '  %s\n' "${failed[@]}"
  exit 1
fi
echo "All items passed (groups: ${groups[*]})."
