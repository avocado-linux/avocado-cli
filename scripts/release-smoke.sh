#!/usr/bin/env bash
# Smoke-test a built avocado binary: it must run, exit 0 on --version, and
# report "avocado <version>" for the expected version.
#
# Usage:
#   scripts/release-smoke.sh <binary> [expected-version]
#   scripts/release-smoke.sh --self-test
#
# The expected version defaults to the [package] version in Cargo.toml.
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(dirname "$script_dir")"

cargo_version() {
  awk '
    /^\[/ { in_package = ($0 == "[package]") }
    in_package && /^version[[:space:]]*=/ {
      line = $0
      sub(/^version[[:space:]]*=[[:space:]]*"/, "", line)
      sub(/".*$/, "", line)
      print line
      exit
    }
  ' "$repo_root/Cargo.toml"
}

# Prints the failure reason and returns non-zero, or returns 0.
smoke() {
  local bin="$1" expected="$2"
  local out_file err_file status=0 out err

  if [[ ! -f "$bin" || ! -x "$bin" ]]; then
    echo "release-smoke: $bin is missing or not executable" >&2
    return 1
  fi

  out_file="$(mktemp)"
  err_file="$(mktemp)"
  "$bin" --version >"$out_file" 2>"$err_file" || status=$?
  out="$(cat "$out_file")"
  err="$(cat "$err_file")"
  rm -f "$out_file" "$err_file"

  if [[ "$status" -ne 0 ]]; then
    echo "release-smoke: $bin --version exited with status $status" >&2
    echo "stderr: $err" >&2
    return 1
  fi
  if [[ -z "$out" ]]; then
    echo "release-smoke: $bin --version printed nothing on stdout" >&2
    echo "stderr: $err" >&2
    return 1
  fi

  # "avocado <version>" must be the whole token pair: followed by a space or
  # the end of the line, so 1.2.0 does not match 1.2.01 or 1.2.0-rc1.
  local first_line="${out%%$'\n'*}"
  if [[ "$first_line" != "avocado $expected" && "$first_line" != "avocado $expected "* ]]; then
    echo "release-smoke: $bin reported '$first_line', expected 'avocado $expected'" >&2
    return 1
  fi

  echo "release-smoke: $bin OK ($first_line)"
}

self_test() {
  # Not local: the EXIT trap runs after this function has returned.
  run=0
  total=0
  local ver="1.2.0"
  dir="$(mktemp -d)"
  trap 'rm -rf "$dir"; echo "self-test: $run/$total run"' EXIT

  fake() { # name, shell body
    printf '#!/bin/sh\n%s\n' "$2" >"$dir/$1"
    chmod +x "$dir/$1"
  }
  expect() { # description, want (pass|fail), binary
    total=$((total + 1))
    local rc=0
    smoke "$3" "$ver" >/dev/null 2>&1 || rc=$?
    run=$((run + 1))
    if [[ "$2" == pass && "$rc" -ne 0 ]] || [[ "$2" == fail && "$rc" -eq 0 ]]; then
      echo "self-test FAILED: $1 (want $2, exit $rc)" >&2
      exit 1
    fi
    echo "self-test ok: $1"
  }

  fake good "echo 'avocado $ver (abc1234 2026-01-01)'"
  fake bare "echo 'avocado $ver'"
  fake exits1 "echo 'avocado $ver'; exit 1"
  fake other "echo 'avocado 9.9.9'"
  fake suffix "echo 'avocado ${ver}1'"
  fake prerelease "echo 'avocado $ver-rc1'"
  fake silent "exit 0"
  fake stderr_only "echo 'avocado $ver' >&2"
  fake signal 'kill -TERM $$'
  : >"$dir/not_exec"

  expect "right version with build info" pass "$dir/good"
  expect "right version, bare" pass "$dir/bare"
  expect "exit 1 with right output" fail "$dir/exits1"
  expect "different version" fail "$dir/other"
  expect "version with digit suffix" fail "$dir/suffix"
  expect "version with prerelease suffix" fail "$dir/prerelease"
  expect "no output" fail "$dir/silent"
  expect "version on stderr only" fail "$dir/stderr_only"
  expect "killed by signal" fail "$dir/signal"
  expect "not executable" fail "$dir/not_exec"
  expect "missing path" fail "$dir/does-not-exist"
}

if [[ "${1:-}" == "--self-test" ]]; then
  self_test
  exit 0
fi

if [[ $# -lt 1 || $# -gt 2 ]]; then
  echo "usage: $0 <binary> [expected-version] | --self-test" >&2
  exit 2
fi

expected="${2:-$(cargo_version)}"
if [[ -z "$expected" ]]; then
  echo "release-smoke: could not read the version from $repo_root/Cargo.toml" >&2
  exit 2
fi

smoke "$1" "$expected"
