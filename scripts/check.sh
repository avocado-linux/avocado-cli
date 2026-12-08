#!/usr/bin/env bash
# Run every quality gate for avocado-cli and report one line per check.
#
#   scripts/check.sh
#
# Checks, in order:
#   fmt       cargo fmt --all -- --check
#   clippy    cargo clippy --locked --all-targets --all-features -- -D warnings
#   test      cargo test --locked, through scripts/test-sandbox.sh
#   coverage  scripts/coverage-production.sh (runs the tests under llvm-cov)
#
# Each check prints `PASS`, `FAIL` or `NOT RUN`, then a final line
# `checks: N/M run` where N counts only checks that actually executed. A check
# that was skipped or exited 2 ("could not run": no sandbox namespace, missing
# tool) is NOT RUN and is not counted in N.
#
# Environment:
#   CHECK_SKIP=name[,name]  skip the named checks (reported NOT RUN)
#
# Exit status: 0 only when every check ran and passed; 1 when any check that
# ran failed; 2 when no check failed but at least one could not run.
set -euo pipefail

SELF=$(readlink -f "${BASH_SOURCE[0]}")
ROOT=$(dirname "$(dirname "$SELF")")
cd "$ROOT"

OUT=$(mktemp -d "${TMPDIR:-/tmp}/avocado-check.XXXXXX")
trap 'rm -rf "$OUT"' EXIT

CHECKS=(fmt clippy test coverage)
TOTAL=${#CHECKS[@]}
RAN=0
FAILED=0
NOTRUN=0

skipped() { # skipped NAME: is NAME listed in CHECK_SKIP
  local s
  IFS=, read -ra s <<<"${CHECK_SKIP:-}"
  local n
  for n in "${s[@]}"; do
    [[ $n == "$1" ]] && return 0
  done
  return 1
}

# devtool-debt: removes a stale .avocado-state before each test run.
# Ceiling: any other test that leaves state in the crate root.
# Upgrade trigger: task 2.2 runs the CLI from a tempdir cwd; delete these lines then.
clear_stale_state() {
  if [[ -e "$ROOT/.avocado-state" ]]; then
    rm -f "$ROOT/.avocado-state"
    echo "removed stale $ROOT/.avocado-state"
  fi
}

# run NAME CMD...: execute one check; its own stdout and stderr go to files.
run() {
  local name=$1 rc
  shift
  if skipped "$name"; then
    echo "NOT RUN $name (skipped by CHECK_SKIP)"
    NOTRUN=$((NOTRUN + 1))
    return 0
  fi
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "NOT RUN $name ($1 not found)"
    NOTRUN=$((NOTRUN + 1))
    return 0
  fi
  rc=0
  "$@" >"$OUT/$name.out" 2>"$OUT/$name.err" </dev/null || rc=$?
  case $rc in
    0)
      RAN=$((RAN + 1))
      echo "PASS    $name"
      ;;
    2)
      NOTRUN=$((NOTRUN + 1))
      echo "NOT RUN $name (exit 2: $(tail -n 1 "$OUT/$name.err"))"
      ;;
    *)
      RAN=$((RAN + 1))
      FAILED=$((FAILED + 1))
      echo "FAIL    $name (exit $rc)"
      tail -n 40 "$OUT/$name.out" "$OUT/$name.err" | sed 's/^/    /'
      ;;
  esac
}

report() {
  echo "checks: $RAN/$TOTAL run"
}

run fmt cargo fmt --all -- --check
run clippy scripts/test-sandbox.sh cargo clippy --locked --all-targets --all-features -- -D warnings
clear_stale_state
run test scripts/test-sandbox.sh cargo test --locked
clear_stale_state
run coverage scripts/coverage-production.sh

report
if ((FAILED > 0)); then
  exit 1
fi
if ((NOTRUN > 0 || RAN != TOTAL)); then
  exit 2
fi
exit 0
