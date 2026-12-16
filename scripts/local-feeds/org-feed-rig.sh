#!/usr/bin/env bash
# End-to-end proof that an `org:` feed works: the CLI mints a short-lived token
# from a stand-in Connect, injects it into a generated .repo, and dnf installs a
# package from a feed that refuses anonymous access.
#
# The stand-in is scripts/local-feeds/edge.py, which implements the same
# contract Connect and the edge lambda will (see edge-contract.md). When the real
# ones exist this script changes by one variable: AVOCADO_CONNECT_URL.
#
# Skips cleanly when python's `cryptography` is unavailable, so the stdlib-only
# rig (run.sh) stays runnable everywhere.
set -uo pipefail
cd "$(dirname "$0")" || exit 1
HERE=$PWD
ROOT=$(cd ../.. && pwd)
AVOCADO=${AVOCADO:-$ROOT/target/debug/avocado}
# Under .local-feeds-test/, which is already gitignored: a scratch directory in
# the repo root shows up in `git status` for anyone who runs the rig.
WORK=$ROOT/.local-feeds-test/org-feed
ORG=${ORG:-acme}
REL=2026
BRANCH=main
TARGET=${TARGET:-qemux86-64}
PAT=test-pat

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); echo "ok   $*"; }
bad() { FAIL=$((FAIL+1)); echo "FAIL $*"; }
die() { echo "error: $*" >&2; exit 1; }

# The CLI pins every org feed to a snapshot, so a feed has to publish one: the
# named repositories as they stood at snapshot 1, under snapshots/1/, and a
# pointer naming it beside the target repository, where the server writes it.
publish_snapshot() {
  local root=$1 repo
  shift
  mkdir -p "$root/snapshots/1/target" "$root/target/$TARGET"
  for repo in "$@"; do
    cp -R "$root/target/$repo" "$root/snapshots/1/target/$repo"
  done
  printf '{"id": "1", "created": "2026-12-15T00:00:00Z"}\n' \
    > "$root/target/$TARGET/snapshots-latest.json"
}

# The snapshot id repos.private is pinned to in the project's lock, or `none`.
# A lock that cannot be read prints nothing, which no check here reads as `none`.
pinned_snapshot() {
  python3 -I -c '
import json, sys
lock = json.load(open(sys.argv[1]))
pin = lock["targets"].get(sys.argv[2], {}).get("feed-snapshots", {}).get("private")
print(pin["snapshot"] if pin else "none")
' "$PROJ/avocado.lock" "$TARGET"
}

python3 -c 'import cryptography' 2>/dev/null \
  || { echo "skipped: python3 'cryptography' is not installed (needed for ES256)"; exit 0; }
[[ -x $AVOCADO ]] || die "no avocado binary at $AVOCADO (cargo build first)"

# shellcheck disable=SC2329  # reached only through the EXIT trap below
cleanup() {
  [[ -n ${EDGE_PID:-} ]] && kill "$EDGE_PID" 2>/dev/null
  [[ -n ${EDGE2_PID:-} ]] && kill "$EDGE2_PID" 2>/dev/null
  [[ -n ${EDGE3_PID:-} ]] && kill "$EDGE3_PID" 2>/dev/null
  [[ -n ${EDGE4_PID:-} ]] && kill "$EDGE4_PID" 2>/dev/null
  return 0
}
trap cleanup EXIT

rm -rf "$WORK"; mkdir -p "$WORK"

# --- a private feed with one package, at the production path layout -----------
# The private tree mirrors the public one, so objects live under
# <rel>/orgs/<org>/<branch>/target/<target>/. edge.py strips everything up to and
# including the branch, so the served root must still carry `target/<target>`.
FEEDROOT=$WORK/feed
REPODIR=$FEEDROOT/target/$TARGET
mkdir -p "$REPODIR"
command -v rpmbuild >/dev/null || die "rpmbuild is required to build the test package"
cat > "$WORK/hello-private.spec" <<'SPEC'
Name: hello-private
Version: 1.0
Release: 1
Summary: a package that only exists behind auth
License: MIT
BuildArch: noarch
%description
Proof that the CLI reached a feed it had to authenticate to.
%install
mkdir -p %{buildroot}/usr/share/hello-private
echo private > %{buildroot}/usr/share/hello-private/marker
%files
/usr/share/hello-private/marker
SPEC
rpmbuild --quiet -bb --define "_topdir $WORK/rpmbuild" "$WORK/hello-private.spec" >/dev/null 2>&1 \
  || die "rpmbuild failed"
cp "$WORK"/rpmbuild/RPMS/noarch/*.rpm "$REPODIR/"
command -v createrepo_c >/dev/null || die "createrepo_c is required"
createrepo_c --quiet "$REPODIR" || die "createrepo_c failed"
# The server always publishes `<name>-ext` next to the target repository and the
# extension half is strict, so an empty one must exist or dnf fails on the 404.
mkdir -p "$FEEDROOT/target/$TARGET-ext"
createrepo_c --quiet "$FEEDROOT/target/$TARGET-ext" || die "createrepo_c failed (ext repo)"
publish_snapshot "$FEEDROOT" "$TARGET" "$TARGET-ext"
ok "built hello-private 1.0 into a private feed with repodata and a snapshot"

# --- the stand-in Connect + edge ---------------------------------------------
PORT=$(python3 -c "import socket;s=socket.socket();s.bind(('',0));print(s.getsockname()[1]);s.close()")
# --tier 3, deliberately not the default: it is what proves the User-Agent
# carries the tier the mint issued rather than a hard-coded floor.
python3 edge.py --dir "$FEEDROOT" --port "$PORT" --pat "$PAT" --org "$ORG" --tier 3 \
  --window 60 --limit-anon 1000 --limit-tier 1:5000 --limit-tier 3:5000 > "$WORK/edge.log" 2>&1 &
EDGE_PID=$!
for _ in $(seq 1 40); do
  curl -sf -o /dev/null "http://127.0.0.1:$PORT/.well-known/jwks.json" && break
  sleep 0.25
done
BASE="http://127.0.0.1:$PORT"
OBJ="private/$REL/orgs/$ORG/$BRANCH/target/$TARGET/repodata/repomd.xml"
code=$(curl -s -o /dev/null -w '%{http_code}' "$BASE/$OBJ")
if [[ $code == 401 ]]; then
  ok "the feed challenges anonymous access (401)"
else
  bad "expected 401 from the feed, got $code"
fi

# --- a project whose only feed is the private one -----------------------------
PROJ=$WORK/project
mkdir -p "$PROJ"
cat > "$PROJ/avocado.yaml" <<YAML
default_target: $TARGET
supported_targets: [$TARGET]

distro:
  release: $REL
  channel: next
  # The private feed first: it must be reachable, not merely configured.
  feeds: [private, avocado]

repos:
  private:
    org: $ORG
    release: $REL
    channel: $BRANCH
    gpgcheck: false

runtimes:
  dev:
    packages: {}

sdk:
  image: "docker.io/avocadolinux/sdk:2026"
  # Deliberately not --network=host: the minted URL is a loopback address, so the
  # rewrite and --add-host have to work on docker's default bridge, exactly as
  # they must for any locally hosted Connect.
YAML

# Env credentials rather than a stored profile: this is the CI path, and it keeps
# the test from touching the developer's real Connect config.
export AVOCADO_CONNECT_TOKEN=$PAT
export AVOCADO_CONNECT_URL=$BASE

# --- the CLI resolves, mints, and hands dnf a working repo --------------------
cd "$PROJ" || die "cannot cd to $PROJ"
# The SDK has to exist before any dnf passthrough: dnf dies on a missing rpmrc
# inside the container before it makes a single HTTP request. This is the one
# network step, and it pulls from the public feed, not the private one.
echo "bootstrapping SDK (network) ..."
if "$AVOCADO" --no-tui sdk install --force > "$WORK/sdk-install.log" 2>&1; then
  ok "sdk install"
else
  tail -20 "$WORK/sdk-install.log" >&2
  bad "sdk install failed (see $WORK/sdk-install.log)"
fi

if "$AVOCADO" --no-tui sdk dnf --dnf-arg --nogpgcheck repoquery hello-private \
     > "$WORK/dnf.log" 2>&1; then
  if grep -q "hello-private" "$WORK/dnf.log"; then
    ok "dnf resolved hello-private from the private feed"
  else
    bad "dnf ran but did not find hello-private (see $WORK/dnf.log)"
  fi
else
  bad "the dnf passthrough failed (see $WORK/dnf.log)"
fi

# The extension half is strict, so dnf must have read the (empty) `-ext` repo.
# Both halves come from the pinned snapshot, never from the channel head.
CHAN="GET /private/$REL/orgs/$ORG/$BRANCH"
if grep -qF "$CHAN/snapshots/1/target/$TARGET-ext/repodata/repomd.xml status=200" "$WORK/edge.log"; then
  ok "dnf read the extension repository from the snapshot (snapshots/1/target/$TARGET-ext)"
else
  bad "no 200 for snapshots/1/target/$TARGET-ext/repodata/repomd.xml in the edge log"
fi
if grep -qF "$CHAN/snapshots/1/target/$TARGET/repodata/repomd.xml status=200" "$WORK/edge.log"; then
  ok "dnf read the target repository from the snapshot (snapshots/1/target/$TARGET)"
else
  bad "no 200 for snapshots/1/target/$TARGET/repodata/repomd.xml in the edge log"
fi
if grep -qF "$CHAN/target/$TARGET/repodata/repomd.xml status=200" "$WORK/edge.log" \
  || grep -qF "$CHAN/target/$TARGET-ext/repodata/repomd.xml status=200" "$WORK/edge.log"; then
  bad "dnf read the channel head although the feed is pinned"
else
  ok "dnf never read the channel head"
fi

# The pin: recorded once, in the lock, from the pointer. Two invocations ran
# (`sdk install`, then the passthrough) and only the first needed to ask.
if [[ $(pinned_snapshot) == 1 ]]; then
  ok "avocado.lock pins repos.private to snapshot 1"
else
  bad "avocado.lock has no feed-snapshots entry for repos.private (got '$(pinned_snapshot)')"
fi
POINTER_READS=$(grep -c "$CHAN/target/$TARGET/snapshots-latest.json status=200" "$WORK/edge.log" || true)
if [[ ${POINTER_READS:-0} -eq 1 ]]; then
  ok "the snapshot pointer was read once"
else
  bad "expected one read of snapshots-latest.json, got ${POINTER_READS:-0}"
fi

# --- the canonical document must record the org, never the token --------------
DOC="$PROJ/.avocado/feeds/$TARGET.json"
if [[ -f $DOC ]]; then
  if grep -q "connect:$ORG" "$DOC"; then
    ok "canonical document records connect:$ORG"
  else
    bad "canonical document has no org identity"
  fi
  if grep -qE '"password"|eyJ[A-Za-z0-9_-]{10}' "$DOC"; then
    bad "canonical document contains a token — it must never be written down"
  else
    ok "canonical document carries no token"
  fi
else
  bad "no canonical document at $DOC"
fi

# --- the mint actually happened, and only once per invocation ----------------
# Exactly one mint per CLI invocation, and this rig makes two that touch feeds
# (`sdk install`, then the dnf passthrough). Not a tidiness check: before feeds
# were materialized once per invocation this was five mints for a single build,
# because every container run re-minted. A per-minute limit on the mint endpoint
# would then refuse an ordinary build.
MINTS=$(grep -c "POST /api/orgs/$ORG/feed-tokens status=200" "$WORK/edge.log" || true)
if [[ ${MINTS:-0} -eq 2 ]]; then
  ok "one feed token per invocation ($MINTS mints for 2 invocations)"
else
  bad "expected 2 mints (one per invocation), got ${MINTS:-0}"
fi
AUTHED=$(grep -c "GET /private/.* status=200" "$WORK/edge.log" || true)
if [[ ${AUTHED:-0} -ge 1 ]]; then
  ok "authenticated feed reads succeeded ($AUTHED)"
else
  bad "no authenticated reads reached the feed"
fi
UA=$(grep -oE "key=[0-9a-f]+" "$WORK/edge.log" | head -1)
if [[ -n $UA ]]; then
  ok "requests carried the client identity ($UA)"
else
  bad "no client identity in the feed's request log"
fi

# The tier must be the one the mint issued, not a constant. edge.py is started
# with --tier 3, so a hard-coded tier/1 fails here. Without this the tier in the
# mint response is decorative and every authenticated client shares one
# rate-limit bucket whatever Connect assigned.
TIERS=$(grep -oE "tier=[0-9]+" "$WORK/edge.log" | sort -u | tr '\n' ' ')
if grep -qE "GET /private/.* tier=3" "$WORK/edge.log"; then
  ok "feed requests carried the minted tier (saw: $TIERS)"
else
  bad "feed requests did not carry the minted tier 3 (saw: $TIERS)"
fi

# --- an extension-only feed: the target repository is absent ------------------
# The server always publishes `<name>-ext`, but a feed may have no target
# packages, so the CLI marks only the target half skip_if_unavailable. dnf must
# try target/$TARGET, take the 404, and still read target/$TARGET-ext. The SDK
# image's dnf.conf defaults skip_if_unavailable to True, which would rescue a
# target half the CLI forgot to mark, so the query overrides it to False: the
# target half then survives only through its own repo file. A second
# edge instance is needed because the edge strips the path through the branch, so
# one instance cannot serve two roots. The SDK volume from above is reused; there
# is no second `sdk install`.
FEEDROOT2=$WORK/feed-ext
mkdir -p "$FEEDROOT2/target/$TARGET-ext"
cp "$WORK"/rpmbuild/RPMS/noarch/*.rpm "$FEEDROOT2/target/$TARGET-ext/"
createrepo_c --quiet "$FEEDROOT2/target/$TARGET-ext" || die "createrepo_c failed (ext-only feed)"
publish_snapshot "$FEEDROOT2" "$TARGET-ext"
PORT2=$(python3 -c "import socket;s=socket.socket();s.bind(('',0));print(s.getsockname()[1]);s.close()")
python3 "$HERE/edge.py" --dir "$FEEDROOT2" --port "$PORT2" --pat "$PAT" --org "$ORG" --tier 3 \
  --window 60 --limit-anon 1000 --limit-tier 1:5000 --limit-tier 3:5000 > "$WORK/edge-ext.log" 2>&1 &
EDGE2_PID=$!
for _ in $(seq 1 40); do
  curl -sf -o /dev/null "http://127.0.0.1:$PORT2/.well-known/jwks.json" && break
  sleep 0.25
done
export AVOCADO_CONNECT_URL=http://127.0.0.1:$PORT2

# A different feed is a different pin: the one recorded above names the first
# edge's host, and a pin that no longer matches is refused. `unlock` drops it.
if "$AVOCADO" --no-tui unlock --target "$TARGET" > "$WORK/unlock.log" 2>&1 && [[ $(pinned_snapshot) == none ]]; then
  ok "unlock dropped the feed pin"
else
  bad "unlock left a feed pin behind (see $WORK/unlock.log)"
fi

if "$AVOCADO" --no-tui sdk dnf --dnf-arg --nogpgcheck \
     --dnf-arg --setopt=skip_if_unavailable=False repoquery hello-private \
     > "$WORK/dnf-ext.log" 2>&1; then
  if grep -q "hello-private" "$WORK/dnf-ext.log"; then
    ok "dnf found hello-private on an extension-only feed"
  else
    bad "dnf ran but did not find hello-private on the extension-only feed (see $WORK/dnf-ext.log)"
  fi
else
  bad "the dnf passthrough failed on the extension-only feed (see $WORK/dnf-ext.log)"
fi
SUB="$CHAN/snapshots/1/target/$TARGET"
if grep -qF "$SUB/repodata/repomd.xml status=404" "$WORK/edge-ext.log"; then
  ok "the missing target repository was tried and skipped (404)"
else
  bad "no 404 for the target repository in the extension-only edge log"
fi
if grep -qF "$SUB-ext/repodata/repomd.xml status=200" "$WORK/edge-ext.log"; then
  ok "the extension repository was read from the snapshot (200)"
else
  bad "no 200 for the extension repository in the extension-only edge log"
fi
if [[ $(pinned_snapshot) == 1 ]]; then
  ok "an extension-only feed is pinned from its pointer"
else
  bad "no pin for the extension-only feed (got '$(pinned_snapshot)')"
fi
MINTS2=$(grep -c "POST /api/orgs/$ORG/feed-tokens status=200" "$WORK/edge-ext.log" || true)
if [[ ${MINTS2:-0} -eq 1 ]]; then
  ok "one feed token for the extension-only invocation"
else
  bad "expected 1 mint on the extension-only feed, got ${MINTS2:-0}"
fi

# --- a feed with no extension repository: the extension half is required -------
# The image default (skip_if_unavailable=True) must not be able to rescue the
# extension half, so this query carries no setopt override: dnf has to fail on
# target/$TARGET-ext, and the failure has to name that repository.
FEEDROOT3=$WORK/feed-noext
mkdir -p "$FEEDROOT3/target/$TARGET"
cp "$WORK"/rpmbuild/RPMS/noarch/*.rpm "$FEEDROOT3/target/$TARGET/"
createrepo_c --quiet "$FEEDROOT3/target/$TARGET" || die "createrepo_c failed (no-ext feed)"
publish_snapshot "$FEEDROOT3" "$TARGET"
PORT3=$(python3 -c "import socket;s=socket.socket();s.bind(('',0));print(s.getsockname()[1]);s.close()")
python3 "$HERE/edge.py" --dir "$FEEDROOT3" --port "$PORT3" --pat "$PAT" --org "$ORG" --tier 3 \
  --window 60 --limit-anon 1000 --limit-tier 1:5000 --limit-tier 3:5000 > "$WORK/edge-noext.log" 2>&1 &
EDGE3_PID=$!
for _ in $(seq 1 40); do
  curl -sf -o /dev/null "http://127.0.0.1:$PORT3/.well-known/jwks.json" && break
  sleep 0.25
done
export AVOCADO_CONNECT_URL=http://127.0.0.1:$PORT3

"$AVOCADO" --no-tui unlock --target "$TARGET" > "$WORK/unlock3.log" 2>&1 || bad "unlock failed (see $WORK/unlock3.log)"

if "$AVOCADO" --no-tui sdk dnf --dnf-arg --nogpgcheck repoquery hello-private \
     > "$WORK/dnf-noext.log" 2>&1; then
  bad "dnf succeeded although the feed has no extension repository (see $WORK/dnf-noext.log)"
else
  ok "dnf failed when the extension repository is missing"
fi
if grep -q "Failed to download metadata for repo 'private-ext'" "$WORK/dnf-noext.log"; then
  ok "dnf failed to download metadata for the extension repository"
else
  bad "dnf did not report a metadata failure for private-ext (see $WORK/dnf-noext.log)"
fi
if grep -qF "$SUB-ext/repodata/repomd.xml status=404" "$WORK/edge-noext.log"; then
  ok "the missing extension repository was requested and answered 404"
else
  bad "no 404 for the extension repository in the no-extension edge log"
fi

# --- a channel with no snapshot pointer: there is no unpinned fallback --------
FEEDROOT4=$WORK/feed-nopointer
mkdir -p "$FEEDROOT4/target/$TARGET" "$FEEDROOT4/target/$TARGET-ext"
cp "$WORK"/rpmbuild/RPMS/noarch/*.rpm "$FEEDROOT4/target/$TARGET/"
createrepo_c --quiet "$FEEDROOT4/target/$TARGET" || die "createrepo_c failed (no-pointer feed)"
createrepo_c --quiet "$FEEDROOT4/target/$TARGET-ext" || die "createrepo_c failed (no-pointer ext repo)"
PORT4=$(python3 -c "import socket;s=socket.socket();s.bind(('',0));print(s.getsockname()[1]);s.close()")
python3 "$HERE/edge.py" --dir "$FEEDROOT4" --port "$PORT4" --pat "$PAT" --org "$ORG" --tier 3 \
  --window 60 --limit-anon 1000 --limit-tier 1:5000 --limit-tier 3:5000 > "$WORK/edge-nopointer.log" 2>&1 &
EDGE4_PID=$!
for _ in $(seq 1 40); do
  curl -sf -o /dev/null "http://127.0.0.1:$PORT4/.well-known/jwks.json" && break
  sleep 0.25
done
export AVOCADO_CONNECT_URL=http://127.0.0.1:$PORT4

"$AVOCADO" --no-tui unlock --target "$TARGET" > "$WORK/unlock4.log" 2>&1 || bad "unlock failed (see $WORK/unlock4.log)"
if "$AVOCADO" --no-tui sdk dnf --dnf-arg --nogpgcheck repoquery hello-private \
     > "$WORK/dnf-nopointer.log" 2>&1; then
  bad "the invocation succeeded although the channel serves no snapshot pointer (see $WORK/dnf-nopointer.log)"
else
  ok "the invocation failed when the channel serves no snapshot pointer"
fi
if grep -q "serves no snapshot pointer" "$WORK/dnf-nopointer.log"; then
  ok "the error says the channel serves no snapshot pointer"
else
  bad "the output does not say the channel serves no snapshot pointer (see $WORK/dnf-nopointer.log)"
fi
if [[ $(pinned_snapshot) == none ]]; then
  ok "no pin was recorded for a channel without a pointer"
else
  bad "a pin was recorded for a channel without a pointer"
fi
if grep -qF "$CHAN/target/$TARGET/snapshots-latest.json status=404" "$WORK/edge-nopointer.log" \
  && ! grep -qF "repodata/repomd.xml status=200" "$WORK/edge-nopointer.log"; then
  ok "the pointer was asked for and answered 404, and no repository was read"
else
  bad "the edge log does not show a 404 pointer and no repository read"
fi

echo
if [[ $FAIL -eq 0 ]]; then
  echo "ALL PASSED ($PASS assertions)  workdir: $WORK"
else
  echo "$FAIL FAILED, $PASS passed  workdir: $WORK"
fi
exit $(( FAIL > 0 ))
