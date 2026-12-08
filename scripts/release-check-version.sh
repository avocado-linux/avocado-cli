#!/usr/bin/env bash
# Fail unless a release tag equals the [package] version in Cargo.toml.
#
# Usage:
#   scripts/release-check-version.sh <tag> [Cargo.toml]
#   scripts/release-check-version.sh --self-test
#
# A leading "v" on the tag is ignored. The rest compares as a full string, so
# 1.3.0-rc.1 matches only a crate version of 1.3.0-rc.1. The Cargo.toml path
# defaults to the one at the repository root.
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(dirname "$script_dir")"

# Prints the version under [package] of the given Cargo.toml, or nothing.
crate_version() {
  awk '
    /^\[/ { in_package = ($0 == "[package]") }
    in_package && /^version[[:space:]]*=/ {
      line = $0
      sub(/^version[[:space:]]*=[[:space:]]*"/, "", line)
      sub(/".*$/, "", line)
      print line
      exit
    }
  ' "$1"
}

# Prints the failure reason and returns non-zero, or returns 0.
check() {
  local tag="$1" cargo_toml="$2" version

  if [[ -z "$tag" ]]; then
    echo "release-check-version: the tag is empty" >&2
    return 1
  fi
  if [[ ! -f "$cargo_toml" ]]; then
    echo "release-check-version: $cargo_toml does not exist" >&2
    return 1
  fi

  version="$(crate_version "$cargo_toml")"
  if [[ -z "$version" ]]; then
    echo "release-check-version: no [package] version found in $cargo_toml" >&2
    return 1
  fi

  tag="${tag#v}"
  if [[ "$tag" != "$version" ]]; then
    echo "release-check-version: tag '$tag' does not match the crate version '$version' in $cargo_toml" >&2
    return 1
  fi
  echo "release-check-version: tag $tag matches the crate version"
}

self_test() {
  local run=0 total=7 failures=0 out

  # Global, not local: the EXIT trap runs after this function has returned.
  dir="$(mktemp -d)"
  trap 'rm -rf "${dir:-}"' EXIT

  # A [workspace.package] version before [package] and a dependency version
  # after it must not be read as the crate version.
  cat >"$dir/Cargo.toml" <<'EOF'
[workspace.package]
version = "9.9.9"

[package]
name = "avocado-cli"
version = "1.3.0"

[dependencies]
version = "7.7.7"
EOF
  cat >"$dir/rc.toml" <<'EOF'
[package]
name = "avocado-cli"
version = "1.3.0-rc.1"
EOF
  cat >"$dir/noversion.toml" <<'EOF'
[package]
name = "avocado-cli"
EOF

  expect_ok() {
    local name="$1"
    shift
    run=$((run + 1))
    if out="$(check "$@" 2>&1)"; then
      echo "ok   $name"
    else
      echo "FAIL $name: $out" >&2
      failures=$((failures + 1))
    fi
  }

  # expect_fail <name> <required output substrings, "|"-separated> <check args>
  expect_fail() {
    local name="$1" needles="$2" needle
    shift 2
    run=$((run + 1))
    if out="$(check "$@" 2>&1)"; then
      echo "FAIL $name: expected a failure, got: $out" >&2
      failures=$((failures + 1))
      return
    fi
    local IFS='|'
    for needle in $needles; do
      if [[ "$out" != *"$needle"* ]]; then
        echo "FAIL $name: output lacks '$needle': $out" >&2
        failures=$((failures + 1))
        return
      fi
    done
    echo "ok   $name"
  }

  expect_ok "tag equals the crate version" "1.3.0" "$dir/Cargo.toml"
  expect_ok "a v-prefixed tag passes" "v1.3.0" "$dir/Cargo.toml"
  expect_fail "a mismatch names both versions" "1.2.0|1.3.0" "1.2.0" "$dir/Cargo.toml"
  expect_ok "an rc tag compares as the full string" "1.3.0-rc.1" "$dir/rc.toml"
  expect_fail "an rc tag does not match its base version" "1.3.0-rc.1|1.3.0" "1.3.0" "$dir/rc.toml"
  expect_fail "a missing Cargo.toml fails" "does not exist" "1.3.0" "$dir/absent.toml"
  expect_fail "an empty tag fails" "tag is empty" "" "$dir/Cargo.toml"

  if [[ "$run" -ne "$total" ]]; then
    echo "self-test: $run/$total run" >&2
    return 1
  fi
  echo "self-test: $run/$total run"
  [[ "$failures" -eq 0 ]]
}

if [[ "${1:-}" == "--self-test" ]]; then
  self_test
  exit
fi

if [[ $# -lt 1 || $# -gt 2 ]]; then
  echo "usage: $0 <tag> [Cargo.toml] | --self-test" >&2
  exit 2
fi
check "$1" "${2:-$repo_root/Cargo.toml}"
