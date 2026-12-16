#!/usr/bin/env bash
# Run one command in a hermetic sandbox for the avocado-cli test suite.
#
#   scripts/test-sandbox.sh CMD [ARGS...]
#
# Inside the sandbox the command sees:
#   - stub docker, sudo, ssh and scp first on PATH (exit 0, 1, 255, 255); each
#     call is logged, so a test can never reach the host container daemon
#   - HOME, XDG_* and TMPDIR in a fresh temp directory removed on exit
#   - DOCKER_HOST pointing at a socket that does not exist
#   - CARGO_*, RUSTUP_HOME, LLVM_*, CI, SANDBOX_*, AVOCADO_ALLOW_NO_SWTPM and
#     AVOCADO_GENERATED_SCRIPTS_DIR passed through, and RUST_MIN_STACK
#     defaulting to 8388608
#   - a network namespace holding only loopback
#
# Exit status: the command's own, except
#   1  the command passed but called the stub docker (set
#      SANDBOX_ALLOW_STUB_CALLS=1 to allow that)
#   2  "sandbox: could not run (<reason>)": no namespace, or a failed probe
set -euo pipefail

die() {
  echo "sandbox: could not run ($1)" >&2
  exit 2
}

# Inner mode: runs inside the namespace, probes it, then execs the command.
# Reached only through this script re-invoking itself.
if [[ ${1:-} == --inner ]]; then
  shift
  if ! command -v python3 >/dev/null 2>&1; then
    die "python3 is needed for the loopback probe"
  fi
  if [[ "$(id -u)" == 0 ]]; then
    die "namespace entered as root, privilege drop failed"
  fi
  # A namespace holds loopback and nothing else. Checked first because one
  # unreachable address proves little: a firewall that drops 1.1.1.1 (a common
  # DNS-over-HTTPS block) would let a namespace that was never applied pass the
  # probe below.
  # if_nameindex asks the kernel for the current namespace's interfaces; reading
  # /sys/class/net instead would list the host's when sysfs was not remounted.
  nics=$(python3 -I -c 'import socket; print(" ".join(sorted(n for _, n in socket.if_nameindex())))' 2>/dev/null)
  if [[ $nics != lo ]]; then
    die "network interfaces other than lo are visible (${nics:-none}), the namespace is not isolated"
  fi
  # A connect outside loopback must fail before anything else runs.
  if timeout 4 bash -c 'exec 3<>/dev/tcp/1.1.1.1/443' 2>/dev/null; then
    die "1.1.1.1:443 is reachable, the namespace is not isolated"
  fi
  python3 -I -c '
import socket
s = socket.socket()
s.bind(("127.0.0.1", 0))
s.listen()
socket.create_connection(s.getsockname(), timeout=2).close()
' 2>/dev/null || die "loopback does not work"
  [[ $# -gt 0 ]] || exit 0
  exec "$@"
fi

if [[ $# -eq 0 ]]; then
  echo "usage: ${0##*/} CMD [ARGS...]" >&2
  exit 2
fi

SELF=$(readlink -f "${BASH_SOURCE[0]}")
SB=$(mktemp -d "${TMPDIR:-/tmp}/avocado-sandbox.XXXXXX")
trap 'rm -rf "$SB"' EXIT
mkdir -p "$SB/bin" "$SB/tmp" "$SB/home/.config" "$SB/home/.local/share" \
  "$SB/home/.local/state" "$SB/home/.cache"
CALLS=$SB/stub-calls.log
: >"$CALLS"

write_stub() { # write_stub NAME EXIT_CODE
  printf '#!/bin/sh\necho "%s $*" >>"%s"\nexit %s\n' "$1" "$CALLS" "$2" >"$SB/bin/$1"
  chmod +x "$SB/bin/$1"
}
write_stub docker 0
write_stub sudo 1
write_stub ssh 255
write_stub scp 255

# The privileged fallback needs the real sudo, found before the stub shadows it.
REAL_SUDO=$(command -v sudo || true)

# Toolchain homes default to the caller's real ones, since HOME is replaced.
CARGO_HOME=${CARGO_HOME:-$HOME/.cargo}
RUSTUP_HOME=${RUSTUP_HOME:-$HOME/.rustup}

ENVV=(
  "PATH=$SB/bin:$PATH"
  "HOME=$SB/home"
  "XDG_CONFIG_HOME=$SB/home/.config"
  "XDG_DATA_HOME=$SB/home/.local/share"
  "XDG_STATE_HOME=$SB/home/.local/state"
  "XDG_CACHE_HOME=$SB/home/.cache"
  "TMPDIR=$SB/tmp"
  "DOCKER_HOST=unix://$SB/no-docker.sock"
  "RUST_MIN_STACK=${RUST_MIN_STACK:-8388608}"
  "CARGO_HOME=$CARGO_HOME"
  "RUSTUP_HOME=$RUSTUP_HOME"
  "LANG=${LANG:-C.UTF-8}"
  "TERM=${TERM:-dumb}"
)
while IFS= read -r name; do
  case $name in
    CARGO_HOME | RUSTUP_HOME) ;;
    CARGO_* | LLVM_* | SANDBOX_* | CI | AVOCADO_ALLOW_NO_SWTPM | AVOCADO_GENERATED_SCRIPTS_DIR) ENVV+=("$name=${!name}") ;;
  esac
done < <(compgen -e)

# enter_ns CMD...: run CMD inside a loopback-only namespace as the caller.
enter_ns() {
  case $METHOD in
    systemd)
      systemd-run --user --wait --pipe --collect --quiet -p PrivateNetwork=yes \
        --working-directory="$PWD" -- env -i "${ENVV[@]}" "$SELF" --inner "$@"
      ;;
    unshare)
      # unshare -n, not -r: the caller keeps its uid after setpriv.
      # shellcheck disable=SC2016 # $1, $2 and "$@" expand in the inner sh
      "$REAL_SUDO" -n unshare -n -- sh -c '
        ip link set lo up || exit 2
        uid=$1 gid=$2
        shift 2
        exec setpriv --reuid="$uid" --regid="$gid" --clear-groups -- "$@"' sh \
        "$(id -u)" "$(id -g)" env -i "${ENVV[@]}" "$SELF" --inner "$@"
      ;;
  esac
}

# Pick the first method whose namespace passes the probe.
METHOD=
REASONS=()
if command -v systemd-run >/dev/null 2>&1; then
  METHOD=systemd
  if probe_err=$(enter_ns 2>&1 </dev/null); then
    :
  else
    REASONS+=("systemd-run: ${probe_err:-failed}")
    METHOD=
  fi
else
  REASONS+=("systemd-run not found")
fi
if [[ -z $METHOD ]]; then
  if [[ -n $REAL_SUDO ]] && command -v unshare >/dev/null 2>&1 && command -v setpriv >/dev/null 2>&1 \
    && command -v ip >/dev/null 2>&1; then
    METHOD=unshare
    if probe_err=$(enter_ns 2>&1 </dev/null); then
      :
    else
      REASONS+=("sudo -n unshare -n: ${probe_err:-failed}")
      METHOD=
    fi
  else
    REASONS+=("sudo, unshare, setpriv or ip not found")
  fi
fi
if [[ -z $METHOD ]]; then
  reason=$(printf '%s; ' "${REASONS[@]}")
  die "${reason%; }"
fi

rc=0
enter_ns "$@" || rc=$?

if [[ $rc -eq 0 && ${SANDBOX_ALLOW_STUB_CALLS:-0} != 1 ]] && grep -q '^docker ' "$CALLS"; then
  echo "sandbox: the command called the stub docker (set SANDBOX_ALLOW_STUB_CALLS=1 to allow):" >&2
  grep '^docker ' "$CALLS" >&2
  rc=1
fi
exit "$rc"
