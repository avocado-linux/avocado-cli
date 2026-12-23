# Offline mode

`--offline` (or `AVOCADO_OFFLINE` set to `1`, `true` or `yes`) stops avocado's own
release, snapshot and feed lookups, and uses the locked pin instead. It is
CLI-side only. It does not make the package manager inside the SDK container
work offline, and it does not stop commands whose purpose is a network call
(see below).

## What it does

With `--offline` or `AVOCADO_OFFLINE=1` set, avocado:

- skips the latest-snapshot pointer lookup,
- skips the snapshot pin HEAD check,
- skips the feed preflight (every command that goes through
  `preflight_feeds_once` and `resolve_and_apply`),
- uses the locked pin from the lock file.

It prints the pin it used once. The locked pin is whatever the last online
`avocado update` recorded, so an old locked pin installs old packages. Check
the printed pin and run `avocado update` online when you need newer packages.

## No locked pin

When the lock file has no pin and the distro feed is the default avocado
repository, `--offline` stops before any request with an error that names the
missing pin and tells you to run `avocado update` while online. Run it once
online to record a pin.

Any other `distro.repo.url` (a mirror, an `http://` spelling of the default,
an explicit port) proceeds unpinned instead of failing, and prints one notice
naming the release, channel and URL, because avocado cannot tell whether that
repository publishes snapshots. If it does, the run resolves the moving
channel, not a snapshot.

## A pin for another feed

When the lock file holds a pin recorded for a different release, channel or
feed URL than the config now names, `--offline` behaves as an online run does:
it warns that the pin does not match and continues on the configured release
unpinned, rather than failing.

## An org feed's pin

A private `org:` feed is pinned in the lock under `feed-snapshots.<name>`,
separately from the distro pin above. `--offline` never reads a feed's snapshot
pointer and never writes that pin; it uses the one the lock holds. A feed with
no recorded pin is not pinned offline, so run an install online once to record
it. A feed that needs a token still fails under `--offline`, as the next section
says.

A feed is pinned by the first command whose stage reads it. A feed scoped with
`stages: [rootfs]` is not pinned, minted for or asked about by `avocado ext fetch`.

`avocado ext fetch --locked` never records a pin either: an `org:` feed with no
pin in `avocado.lock` is an error that names the feed and says that
`avocado install` records one. A feed that has a pin is
used as it is, with no request for its pointer. A pin that no longer matches
the feed is an error under `--locked`.

Editing a feed's `release:` or `channel:` in `avocado.yaml` pins that feed again
from the new channel's pointer and prints a `Re-pinned` line with the old and
new snapshot; other feeds' pins are untouched. The package versions the lock
resolved from the old channel stay locked, and the line says so. When the new
snapshot does not carry a locked version and no other enabled repo does
either, an install into an empty sysroot, such as a new checkout or CI, fails
with a dnf error such as `No match for argument`. If the locked version is
already in the sysroot, dnf can report `already installed` instead. The same
project can therefore pass on a development machine and fail on a clean
checkout.

A changed org or feed host is an error that names the field, because a
snapshot id from another deployment or tenant is not comparable. Run
`avocado update`, then `avocado install`.

`avocado update` clears the target's package, kernel and feed pins, including
the other feeds' pins. It pins the channel's latest distro snapshot if the
lookup finds one. If the distro feed serves no snapshots or `releasever` is
overridden, update leaves the distro unpinned. The next `avocado install`
resolves and locks the package versions and pins the org feed again when it
uses that feed.

A pinned project sees a newly published extension after the render that
publishes it moves the channel's pointer and `avocado update` is run. In a
channel that has a distro build, the publish queues a full bundle render that
moves the pointer, so the extension appears when that render finishes, not
instantly. In an extension-only channel the extension render moves the pointer
itself.

## Commands that need the network

- `avocado update` fails under `--offline` when it needs to look up the
  channel's latest snapshot. If you override `releasever` or the distro
  lacks a release or channel, update skips the lookup and clears the
  target's pins even under `--offline`.
- A private `org:` feed needs a short-lived Connect token minted over HTTPS.
  When an enabled `org:` feed has no token yet, `--offline` fails naming the
  feed instead of opening a connection.

`--offline` gates only avocado's release, snapshot and feed lookups described
on this page. Every other command connects as usual under `--offline`,
including:

- `avocado init --reference`, which downloads the reference from GitHub,
- `avocado upgrade`,
- `avocado vm update`,
- `avocado connect` (login calls `GET /api/me`),
- `avocado runtime deploy`, which connects to the device over SSH.

## What it does not do

The package manager (dnf) inside the SDK container still fetches metadata and
packages from remote feeds. The distro feed is a remote feed, so an install that
needs a remote feed fails with the package manager's own error unless the
network is available. Fully network-less installs need a persisted package
cache, which avocado does not provide yet.

To provision a board from a machine that cannot reach the package feed, pack the
bundle with `avocado provision --pack <dir> --carry-sdk` on a machine that has
the SDK installed. The replay then installs the SDK from the bundle, but it still
needs the SDK container image; see [bundles.md](bundles.md#carrying-the-sdk).

## Overrides

Setting `AVOCADO_SDK_REPO_RELEASE`, the config `releasever`, or
`AVOCADO_RELEASEVER` keeps its existing behavior under `--offline`.
