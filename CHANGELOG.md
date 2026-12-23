# Changelog

All notable changes to `avocado-cli` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- **Stacks (opt-in): SDK installs shared across projects.** With
  `enabled: true` under `stacks:` in `~/.avocado/config.yaml` (or
  `AVOCADO_STACKS=on`), `sdk install` builds a project's
  `/opt/_avocado/<target>` as content-addressed layers: the SDK bootstrap,
  the target base (rootfs, initramfs and the platform SDK packages) and the
  project's own additions. Another project whose inputs match reuses them
  instead of installing, and gets the lock pins of what it reused. Layers are
  shared when the feed is pinned to a snapshot and every enabled `repos:`
  feed is a `path:` feed (see docs/layer-sharing.md). Files are stored once
  by content; each project keeps
  its private paths (extension and runtime outputs, build stamps) out of
  shared layers. Needs rootful docker that can run `--privileged` and Linux
  6.5+ (layers mount file-backed on 6.12+, through loop devices below); a
  host that cannot run stacks uses plain volumes, with a warning. Stacks live
  in `/var/lib/avocado/stacks` on the docker host unless `stacks.root` in
  `~/.avocado/config.yaml` (or `AVOCADO_STACKS`) says otherwise,
  and keep 20 GiB free there unless `gc:` sets a limit. A `root:` also turns
  them on; `enabled: false` or `AVOCADO_STACKS=off` keeps them off. `commit: false` (or
  `AVOCADO_STACKS_COMMIT=0`) reuses layers but stops the CLI from committing
  any; what a step builds stays in the project's view, and a re-run with the
  same inputs keeps it instead of building it again. It is not a trust boundary: a job that runs the CLI also runs the
  privileged helper against the shared root and can change its own
  environment, so a job whose inputs are untrusted (CI building pull
  requests) needs a stacks root of its own, not this setting. A project installed on a plain volume moves
  over on its next install: its outputs move into its view, and the old
  SDK tree is deleted rather than left hidden under it. Adoption refuses
  symlinked mount paths. Reusing a layer restores its pins even when the
  target has no entry in `avocado.lock`. While a project on
  stacks runs where they cannot run (or with them turned off), `sdk install`
  and the clean commands (`sdk clean`, `rootfs clean`, `initramfs clean`,
  `clean --stamps`) refuse rather than change the empty volume and report
  success, and `save` refuses rather than archive an empty SDK (after a
  reboot or an avocado-vm restart it remounts the view first). Removing its volume (`avocado clean`) still drops its view first,
  and refuses when that cannot be done while the view may be mounted where
  the CLI cannot see it (avocado-vm), naming the by-hand way out.
  `avocado prune` and `avocado clean --force` warn when Docker cannot
  remove a container and include the container ID and Docker's error.
- **`avocado stack`: see and reclaim the space stacks use.** `status`
  shows totals, what is reclaimable now, every project's view and every
  layer with what evicting it alone would free and what holds it. `gc`
  evicts layers no project uses (all of them, or down to `--max-size` /
  `--min-free`; leaves first, so shared base layers go last), `prune` drops
  views whose project or volume is gone, `drop` releases one project's
  views, `destroy --yes` deletes all stacks (their files are root-owned),
  and `config` shows the effective settings and whether stacks work on
  this host. The ones that change something take `--dry-run`. `gc:` limits in
  the config file run the same cleanup after each `sdk install`. The helper
  image is `ghcr.io/avocado-linux/avocado-stacks:<CLI version>` (`:edge` for
  development builds). Each CLI build runs its own helper preflight on
  first use. A failed verification mount releases its temporary view.
  The helper rejects layer keys containing path
  separators or `..` before opening the store for `check`, `use`, or `commit`.
- **Layer sharing rule documented.** SDK layers are reused across projects
  when the distro feed is pinned to a snapshot and every enabled custom feed
  in `repos:` is a `path:` feed, which has a content identity (the sha256 of
  its `repodata/repomd.xml`). A project that enables a `url:` or `org:` feed
  keeps its layers private, and `sdk install` prints a notice naming the first
  such feed. Run `avocado feed index` after changing a feed directory: the key
  sees only `repomd.xml`, so an RPM replaced in place without re-indexing
  reuses the old layer. A feed re-indexed while `sdk install` runs makes that
  install commit nothing shared. See docs/layer-sharing.md.

## [1.3.0] - 2026-12-18

### Added
- **The SBOM lists components an extension ships in
  `usr/share/avocado/sbom.d`.** An install step can write one or more JSON
  files (format 1) into that directory of the extension tree, each declaring
  components with a name, a version and a non-RPM package URL, and
  `avocado sbom` and `connect upload` report them as packages of the
  extension's scope, marked with the file that declared them. Up to 16 files of
  at most 512 KiB and at most 1,000 components are read per extension, and
  `connect upload` warns when an image's SBOM lists more than 10,000 packages.
  An invalid file, a file that is or
  sits below a symbolic link, or a file beyond a limit is skipped with a
  warning that names it, and the scan still completes. The format has no hash
  member. See `docs/features/sbom-fragments.md`.
- **The SBOM warns about an extension that builds content and reports
  nothing.** When an extension of the configuration has a compile section or an
  install script, is part of the scan, and its scope holds no RPM package and no
  fragment component, the SBOM emits a warning that names the extension and the
  content. A fragment with an empty `components` array records that the
  extension has nothing to report and silences it. The warning changes neither
  the document nor the exit status.

### Changed
- **`connect ext publish` checks `--targets` against the RPM before any
  request.** The feed routes a package by the `avocado-target(<machine>)`
  provides in the RPM header, so `--targets` only records the request. The
  publish now reads the header first and refuses a `--targets` that names a
  machine the RPM does not provide, printing both lists. A `--targets` narrower
  than the provides prints a warning naming both lists and publishes, since the
  package is still routed to every provided machine. An RPM that provides
  `avocado-target(*)` is accepted for any list and the output says it is a
  wildcard; only that exact provide is the wildcard, so `avocado-target(imx*)`
  is a literal machine name. A header that cannot be read (truncated, bad magic,
  offsets past the end, an unterminated string) is refused, so a corrupt RPM is
  no longer uploaded unread, and so is an RPM with no `avocado-target` provide,
  which ingest rejects after the upload. A `supported_targets`-derived list is not checked;
  only an explicit `--targets` is. A wildcard RPM with `--targets` prints a
  warning and publishes as before.

### Fixed
- **A package extension declared with a release, such as `0.3.1-r0`, keeps
  replaying the lock entry that holds it.** An `-rN` suffix in `avocado.yaml`
  is read as a semver pre-release, which never matched a lock entry
  `0.3.1-r0` or `0.3.1-r0.<arch>`, so an unchanged project was judged stale.
  A declaration now also matches when it equals the locked version and release.
  Versions such as `1.0.0-rc.1` keep their pre-release reading. When a
  declaration still does not match, the `--locked` message names the form the
  CLI requests and says to declare the version without the release, and that an
  epoch in a declaration never matches the lock. Offline, an installed
  extension whose declared version moved past the lock is still kept, and the
  fetch now prints a warning saying the declared version was not applied.
- **The lock now names a package whose name carries the kernel version.**
  An extension, runtime, rootfs or initramfs package declared with
  `{{ avocado.kernel.version }}` in its name was installed under the resolved
  name but looked up in the installed-package query under the template. The
  query split it into junk
  tokens that match nothing, so the package got no entry in `avocado.lock`
  while its siblings did. The query now uses the resolved name, so the lock
  records such a package with its version and repo, and the removed-package
  check compares the resolved names, so the package is not read as removed on
  the next run.
- **`avocado install` picks up a changed `version:` of a package extension.**
  The lock entry of a package extension decided the requested version even
  after `avocado.yaml` declared a different one, so a bump from 0.3.1 to 0.3.2
  kept installing 0.3.1 until the entry was deleted by hand, and `ext fetch`
  skipped an installed extension whose lock entry was stale. Only an exact
  version is re-resolved when the yaml changes: it now resolves from the feed
  and the lock is re-recorded. A `*` or a glob such as `0.3.*` keeps following
  the lock, as does a declaration the lock still matches, so a clean reinstall
  gives the same lock. Offline mode keeps an installed extension as it is,
  without refreshing the lock. Other extensions and the distro pin are
  untouched. A pinned dependency the yaml now declares at another exact
  version is no longer replayed from the lock. `ext fetch --locked` now refuses
  a stale entry before it runs a transaction.
- **`connect auth login` stops waiting when its link expires.** The browser
  login used to wait forever after announcing a 5 minute expiry. It now exits
  non-zero with "login expired after 5 minutes" once that passes. Logging in
  with `--org` for an organization you are not in now sends the browser an
  `org_not_member` error, so the login page can say why instead of showing a
  generic failure.

## [1.3.0-rc.1] - 2026-12-16

### Added
- **An `org:` feed is pinned in `avocado.lock`.** The first time a command uses
  an `org:` feed, the CLI reads `snapshots-latest.json` from the feed's channel
  (`<release>/orgs/<org>/<channel>/target/<target>/`) with the feed token and
  records the snapshot under `feed-snapshots.<name>`: release, channel,
  snapshot id, the feed URL, the snapshot's creation time and the org. Every
  later run reads both repositories of the feed, `<name>` and `<name>-ext`, from
  `snapshots/<id>` and not from the channel head, so a clean and a rebuild
  install the same packages. The pin is kept apart from the distro's
  `repo-snapshot`, so each one drifts, and is reported, on its own, and one pin
  covers both repositories because they are published in one snapshot. A feed
  scoped with `stages:` is pinned by the first command whose stage reads it, so
  an `ext fetch` of a project whose org feed is `stages: [rootfs]` neither logs
  in for it nor reads its pointer, and `ext fetch --locked` does not fail on
  its missing pin.
  `avocado update` and `avocado unlock` drop it, and the next install pins the
  latest snapshot. The lock is written as version 9 only while it holds such a
  pin, and as version 8 otherwise.
- **An `org:` feed also reads the organization's extension repository.** A
  `repos:` entry with `org: <org-id>` now resolves to two repositories under the
  entry's release and channel: `<name>` at `target/<target>` and `<name>-ext`
  at `target/<target>-ext`. Both carry the entry's `stages`, `targets` and
  priority, and share the one feed token. The target repository is optional
  (`skip_if_unavailable=1`): dnf skips it when the organization publishes only
  extensions. The extension repository is required (`skip_if_unavailable=0`).
  Both hold whatever default the SDK image's dnf.conf sets. A `repos:` entry
  cannot define `<name>-ext` next to an `org:` feed `<name>`. An `org:` feed
  name cannot end in `-target`, because its `-ext` half would match the
  built-in `*-target-ext` glob, and with `distro.org` set it cannot equal the
  target name. The lock still records one feed per `repos:` entry.
  An extension that must come from the extension repository alone sets
  `source.repo_name: <name>-ext`. A project with an `org:` feed rebuilds its
  sysroots once after upgrading, because the resolved feed set the build is
  keyed on gained a feed.
- **`source_date_epoch` also pins SDK package RPMs.** With the key set,
  `avocado sdk package` exports `SOURCE_DATE_EPOCH` to the packaging step and
  builds each RPM with its build time and file times fixed to that value, so the
  same inputs produce the same RPM. Unset, SDK package RPMs keep their natural
  times, as before. The schema description of `source_date_epoch` now says so.
- **`distro.org` takes the whole distro from an organization's private feed.**
  `distro: { release: 2026, channel: next, org: <org-id> }` points the SDK and
  target repositories at `https://repos.peridio.com/private/<release>/orgs/<org>/<channel>`
  (an explicit `distro.repo.url` still wins). The CLI mints one Connect feed
  token per run, from your login or `AVOCADO_CONNECT_TOKEN`/`AVOCADO_CONNECT_URL`
  in CI, and sends it to every distro repository: the SDK host and target
  repositories, the rootfs, initramfs, runtime and extension sysroots, add-on
  feeds, and the CLI's own snapshot and preflight requests. The token never
  reaches dnf's command line, logs or the SDK volume: dnf reads it from private,
  in-memory copies of the distro's repo files. Third-party `repos:` feeds never
  get it, and under `distro.org` a `repos:` feed may not take a distro repo name
  (`avocado-sdk`, `<target>-*`). Snapshot pinning works as on the public feed,
  and the lock's `repo-snapshot` and the SBOM's feed provenance record the `org`. `AVOCADO_DISTRO_ORG`
  overrides the key; an empty value clears it. Omit `org` for Avocado's
  public feed, which is unchanged.
- **`avocado connect ext publish --private-channel <BRANCH>` publishes into an
  organization's private channel.** It targets `orgs/<org>/<BRANCH>` of the
  publish organization (`--org`, else `connect.org`, a lowercase hyphenated
  UUID) and takes the release from `distro.release`.
- **`avocado connect ext publish` resolves `distro.org` for each machine it
  publishes.** The guard checks the requested machines (`--targets` or
  `supported_targets`) and the RPM's `avocado-target(...)` provides, which
  determine where Connect distributes the package. A narrower request cannot
  hide a private machine. If the RPM declares a wildcard or no targets, or the
  request covers all targets, the guard checks the default target, every
  `distro.target-<machine>` block that can change the organization (including
  overrides used by a templated `org`), and the base
  `distro.org` inherited by machines without a block. A `supported_targets`
  list containing `*`, including `[imx93, '*']`, sends `target_machines: []`.
  The config is read once, so `-C /dev/stdin` works for multiple machines.
  `AVOCADO_DISTRO_ORG` overrides every machine's organization. An empty
  value clears it. An `org` in `repos` describes a feed the project reads
  and does not affect publishing.

### Changed
- **An `org:` feed must have a snapshot to pin, and a pinned project needs this
  CLI.** A channel that serves no snapshot pointer (404, or the 403 a CDN
  answers for a missing object) now stops the install with an error that names
  the feed, the channel and the pointer URL. There is no unpinned fallback:
  publish a snapshot to the channel, or remove the feed from `avocado.yaml`. A
  5xx is reported as an unavailable feed, with the feed, channel and status and
  no advice to change the config. Changing a feed's `release:` or
  `channel:` in `avocado.yaml` pins that feed again from the new channel's
  pointer and prints `Re-pinned repos.<name>: ...` with the old and new
  snapshot; other feeds' pins are untouched. The line also says package
  versions stay locked, that `avocado update` drops every pin and that the next
  install re-resolves them. It and the `Pinned` line go to stderr, show under
  the progress display and stay quiet under `--output json`. A pin whose host
  or org no longer matches the feed is an error that names the field, says
  only a change of release or channel re-pins by itself, and says to run
  `avocado update` and then `avocado install` (update drops every pin of the
  target and re-resolves its packages; install pins the feed again).
  The CLI will not read the snapshot pointer with `tls_verify: false`,
  because it sends the feed token with that request, so an `org:` feed that sets
  it cannot be pinned (a feed already pinned is read as before). A project that
  holds a pin is written as lock version 9, which the released 1.2.0 refuses
  with `Lock file version 9 is newer than supported version 8` on the commands
  that load the lock: `install`, `build`, `fetch`, `update`, `unlock`,
  `sdk install`, `rootfs install`, `ext install`, `runtime install` and
  `runtime build`. Not every command loads it. 1.2.0's `sdk dnf` and `sdk run`
  load the lock only to record the feed set, print that error as an info line
  and carry on, reading the org feed from its live channel head, so a teammate
  on 1.2.0 can run them against the head of a channel the project pins.
  `sbom`, `ext list` and `runtime list` did not read the lock in the check. That
  is not a regression, since 1.2.0 never pinned an org feed. A project that
  pins an org feed should set `cli_requirement` to a release that has pinning,
  so every older CLI stops at load. A project with no pin is still written as
  version 8 and is read as before. A pin of a feed that leaves the
  config is dropped, and so is the reason for version 9. `ext fetch --locked`
  never records a pin: an `org:` feed with no pin in the lock is an error that
  names the feed and says `avocado install` records one,
  and the command asks the feed for nothing and writes nothing for it, and a
  pin that no longer matches the feed is an error there instead of a re-pin. A
  project with an `org:` feed rebuilds its sysroots once after upgrading,
  because the feed's paths move into its snapshot. A project that builds more
  than one target must scope each `org:` feed with `targets:`. An unscoped feed
  applies to every target, and a channel has `target/<machine>-ext` and a
  snapshot pointer only for the machines it was rendered for, so for any other
  target dnf fails on the missing extension repository, or the install stops
  because no pointer is served, with an error that names `targets:`. A pinned
  project sees an extension published later only after the render that
  publishes it moves the channel's pointer and `avocado update` is run.
- **The runtime version is no longer stamped into the rootfs image's
  `os-release`.** `avocado build` wrote `AVOCADO_RUNTIME_VERSION` into the
  image, and the version changes on every build. A freshly built rootfs image
  (a clean checkout or CI cache, `avocado clean`, or a changed rootfs input)
  therefore differed from the last one even when the OS was the same, and so
  did its OS bundle. avocadoctl compares the bundle hash, so a device took such
  a runtime as a new OS, wrote the other slot and rebooted for an update that
  only changed an extension. `AVOCADO_OS_BUILD_ID` and `AVOCADO_RUNTIME_NAME`
  are still stamped, and `avocadoctl runtime list` still reports the active
  runtime's version. The first update from an image built before this change
  to one built after it still applies an OS bundle once, because the two
  differ by that line.
  An existing rootfs image is rebuilt once after upgrading, so a builder with
  a warm cache and a clean one produce the same OS bundle.
- **`--connect-sign` help and the local-deploy warning name a claimed device.**
  They said the flag is for a device that has received a Connect OTA update. A
  device claimed in Connect holds the Connect server key as its trust anchor
  before any OTA, so a deploy signed with the local key is rejected by it too.
  Both texts now say so.
- **TUF signing treats the keytype as data.** Root, targets, snapshot,
  timestamp and delegation metadata can now carry key lists and thresholds
  above 1, and each key is written with its own `keytype` and `scheme`. The
  default output is unchanged: one Ed25519 key per role, threshold 1, byte for
  byte what earlier releases wrote. `connect trust promote-root` and
  `rotate-server-key` sign through the same signer as `build` and `deploy`.
  An experimental ML-DSA-65 keytype (`signing-keys create --algorithm
  ml-dsa-65`) is refused unless `AVOCADO_TUF_EXPERIMENTAL_KEYTYPES=1` is set,
  because devices without a verifier for it would stop taking updates. Its
  private key file carries an `ml-dsa-65:` prefix so image signing (in this
  and older releases) refuses it instead of signing with a derived Ed25519
  key, and Connect projects refuse it at build time. A role or delegation made
  only of ML-DSA-65 keys is refused: no released avocadoctl verifies it, so it
  is allowed only next to an Ed25519 key.
  `connect keys register` now refuses a non-Ed25519 key, which Connect would
  have recorded as Ed25519.
- **An extension's SBOM excludes packages inherited from its seed dependency.**
  When an extension's package database was seeded from the extension it
  `depends_on`, the SBOM now lists only the packages the extension itself adds,
  not the ones it inherited. This applies to both scope forms the scan emits:
  `ext:<runtime>/<name>` for each runtime's extension and the runtime-less
  `ext:<name>` for the install tree. SBOM contents change for every project
  whose extensions use `depends_on`: an extension that depends on another
  extension lists far fewer packages than before. The SBOM step also warns when
  a seed dependency is missing from the scan, and when a dependency-seeded
  extension still reports at least half of the packages its seed's database
  held before subtraction, since either means inherited packages may still be
  counted. A package the extension installs itself stays listed even when its
  dependency holds the same name: a different version, release, architecture
  or rebuild of that package is the extension's own.
- **Deploy and build errors no longer send you to `connect trust promote-root`.**
  A Connect-signed deploy (`avocado deploy --connect-sign`) needs a local
  `signing.key` and `connect.server_key`, not a level 2 root promotion, which
  hands the organization's root role to a key you hold. The "No root.json found"
  error and the `--connect-sign` help now name `signing.key`,
  `connect.server_key` and `--connect-sign`. The build error for a missing
  `connect.server_key` now points at `avocado connect server-key`, which prints
  the value to copy, since `promote-root` does not write that setting.
- **`provision --bundle` stubs a missing `path:` feed.** A replay on a machine
  that lacks a `path:` feed directory writes an empty, valid repo there and
  prints a warning, instead of failing on the missing `repodata/repomd.xml`.
  The stub needs no `createrepo_c` on the host, is refused when the feed
  resolves outside the replay directory or through a symlink, and is reported
  again, not rewritten, when a replay is retried in the same directory. It
  helps only when the SDK needs nothing from that feed: a lock that pins
  locally built SDK packages from the `path:` feed still fails, now with an
  error naming the stubbed feeds.
- **Update metadata versions follow the build host's generation time.** Every
  TUF metadata `version` is the time `avocado build` signs, so a later build
  always carries a greater version. A device that sets `versions = "enforce"`
  refuses an older build (a deliberate downgrade) and a build from a host whose
  clock is behind; installing an older build means re-signing it.
- **The runtime manifest records the OS bundle digest.** It gains
  `os_bundle.bundle_json_sha256`, and the build warns when `bundle.json` is
  missing so the field cannot be written. avocadoctl refuses to stream a
  runtime without that field, so until a release carries this change, a runtime
  built by an earlier CLI cannot stream to a device running that avocadoctl.
- **`avocado connect ext publish` refuses a publish that would reach the public
  feed from a project on a private feed.** With `distro.org` (or
  `AVOCADO_DISTRO_ORG`) set, a script must add `--private-channel <branch>`, or
  clear `distro.org` for a public publish.
- **`avocado connect ext publish` fails on an `avocado.yaml` that exists but
  cannot be loaded.** A missing default `avocado.yaml` is still fine (an
  explicit `-C` path must exist, see below).
- **An uppercase organization UUID in `distro.org` or an `org:` feed is
  refused.** Write it in lowercase, the form publish uses in the feed path.
- **`avocado connect ext publish` fails on a `-C` path that does not exist.**
  An explicit `-C`/`--config` path that does not exist, a dangling symlink
  included, used to read as an
  absent config, so a typo hid a `distro.org` that lives only in that file and
  the publish went to the public channel. It is now an error that names the
  path. The default `avocado.yaml` may still be absent, so CI that publishes
  with environment variables alone is unaffected. A job that passes `-C` to a
  file present only on some runners drops `-C` or creates the file.
- **`avocado connect ext publish` refuses machines that disagree on
  `distro.org` and an empty `--targets`.** Package machines for different
  organizations in separate RPMs. An empty variable in `--targets "$TARGETS"`
  now fails. Omit the flag to use `supported_targets`. A config that loads for
  the default target but not for a listed machine stops the publish, naming the
  machine. A `supported_targets` that is an empty list or a string other than
  `*`, and a `--targets` wildcard, name no machine and are errors too: all
  targets is `supported_targets: '*'` or no key, which is also how a project
  that lists machines publishes an all-targets package.
- **Building the CLI from source needs Rust 1.100 or newer.** `rust-version` in
  `Cargo.toml` is now 1.100. For SDK builds, check that your channel provides
  `nativesdk-rust` 1.100 or newer. Cargo rejects older compilers before the
  build starts. Released binaries are unaffected.

### Fixed
- **`avocado connect ext publish` shows the server's reason for a 403.** A 403
  whose body carries a `message` now prints it, with the `error` code beside it,
  for example a tenant org publishing into a public channel. It used to say the
  publish is "super-admin only for now" for every 403, which is wrong when the
  user is a super-admin. A 403 with no usable body keeps the old text.
- **`avocado upgrade` fails with a non-zero exit and says why.** A lookup,
  download, checksum or apply failure now exits 1 with the cause. A release
  with no pre-built binary for the target or no `.sha256` asset, or a tag that
  does not exist, is an error too; it used to print a message and exit 0. The
  archive's sha256 is checked against the published `.sha256` before the
  executable is replaced, a rollback copy is kept and restored if the new
  binary fails `--version`, and a stalled download times out.
- **`ext ... --runtime` rejects an undefined runtime.** `avocado ext install`,
  `build`, `checkout`, `dnf`, `clean`, `image` and `package` with `--runtime X`
  exit non-zero naming `X` and the available runtimes, instead of silently
  using the legacy layout.
- **`avocado connect upload` refuses a deploy option without a cohort.**
  `--deploy-name`, `--deploy-tag` or `--deploy-activate` without
  `--deploy-cohort` is refused before any request: it exits non-zero and names
  `--deploy-cohort`.
- **`avocado sign` honors `--no-stamps` and `--sdk-arch`.** The shortcut now
  forwards both flags like `avocado runtime sign`.
- **`avocado load` refuses archive entries that escape the extraction root.**
  Symlinked ancestors, `../` components and hardlinks that climb out fail with
  the entry named, and symlinks are recreated instead of followed.
- **SDK containers mount only the signing key a step uses.** The whole
  signing-keys directory is no longer mounted; a signing step gets its own
  key's files, read-only.
- **A panicking scheduler task fails `build` and `install`.** The run exits
  with an error instead of hanging.
- **Signing out of the default Connect profile no longer leaves you signed
  out after signing in again.** `connect auth logout` of the default profile
  makes the first remaining profile by name the default, and says which
  profile and server that is (JSON output gains `default_profile`). `connect
  auth login` makes the profile it saves the default whenever the default
  names no profile, so a credentials file an older CLI left pointing at a
  removed profile heals on the next login.
- **`avocado unlock -e` no longer leaves a stale extension definition in
  charge.** A package extension's definition is cached under the SDK's
  `includes/<name>` the first time it is fetched, and `install` kept that
  cached copy without checking which version it came from. After `unlock -e`,
  the next `install` therefore resolved the old version again even though the
  feed had a newer one, and nothing said so; only `ext fetch -f` fixed it. A
  cached package extension that the lock does not pin to a version is now
  fetched again. A pinned one, a path or git extension, and any extension under
  `--offline` keep the cached copy.
- **`--offline` reaches the replay's `sdk install`.** `provision --bundle`
  passes `AVOCADO_OFFLINE=1` to the `sdk install` child it runs when the
  replay is offline, so that child makes no snapshot or feed request either.
  The variable is set for that child only, not in avocado's own environment.
- **`provision --bundle` adds `--privileged` when priming Docker.** Replay
  derives the provisioning container args the way `runtime provision` does,
  so a bundled runtime whose extensions declare `docker_images` gets
  `--privileged` and can start `dockerd`. An explicit `--privileged=false`
  from the profile is kept.
- **`connect clean` keeps comments after the connect-config extension.**
  Removing `avocado-ext-connect-config` no longer deletes the blank lines and
  comments that follow its block, such as a comment above the next extension
  or a section header after the last one.
- **`provision --bundle` gives the container the same device env as
  `avocado provision`.** Replay binds a read-only copy of the host mount
  table and exports it where `avocado provision` does. `AVOCADO_USB_PASSTHROUGH`
  defaults to `0` under Docker Desktop and `1` elsewhere, and a `--env` value
  you pass wins; it was always `1`. `AVOCADO_AGENT_SOCK` is also set when the
  run is routed through the avocado-vm, not only when the socket exists on
  the host.
- **A file removed from `var_files` leaves var staging.** Var staging persists
  between builds and the var image is made from it, so a file dropped from an
  extension's or a runtime's `var_files` stayed and reached the device on the
  next provision. `runtime build` now records what the `var_files` copies
  place, in `.stamps/runtime/<runtime>/var-staging.files`, and on the next
  build removes what the current `var_files` no longer provide. A directory
  goes only when it is empty, and files that `var_files` did not place stay.
  The first build with this version has no record, so it removes nothing:
  files that an earlier version left stay. To remove them once, run
  `avocado runtime clean <runtime>`, then `avocado install` and
  `avocado build`.

### Added
- **`live_devices` in a provision profile's `container` block.** Set to
  `true`, it bind-mounts the host's `/dev` into the provisioning container
  and adds `--privileged` unless the profile sets `privileged`, because
  Docker denies opening block and USB devices otherwise. The container
  sees devices that appear or re-enumerate after it starts, such as a board
  leaving USB recovery mode and coming back as a mass-storage device. It applies the same way to `avocado provision` and to
  `avocado provision --bundle` replay. It is off by default. Set to `false`,
  it strips a hand-written `/dev` bind (`-v` or `--mount`, any spelling of
  the path) from the profile's or the SDK's `container_args`. `sdk.container`
  rejects the key. Under hub USB scoping (`AVOCADO_USB_VIEW` set) a profile
  that sets `live_devices: true` is refused before the container starts, in
  `avocado provision` and in replay. A hand-written mount onto the container's
  `/dev` is kept, as it was before hub scoping.
  A `--privileged` container alone still sees the host's devices as they were
  when it started.

### Changed
- **`avocado.lock` records providers.** A package requested by a Provides name, such as `kernel-module-*`, now has an entry in a new per-sysroot `providers` map naming the package that satisfied it; the existing version map is unchanged.
- **Off-kernel exclusion covers any package named for another kernel version.** A package whose name ends in `-<version>` of an off-kernel version is now excluded, which can surface a dnf resolution error where an off-kernel package used to install silently.
- **A kernel block with only `version` is now an error.** It pinned kernel-versioned packages to that version without installing a kernel image, so `runtime build` and `runtime install` now fail naming the runtime and asking for `package:` or `compile:`.
- **Invalid runtime `kernel:` blocks fail instead of installing the default kernel.** `package` with `compile`, or `compile` without `install`, used to exit 0 with the platform default; the validation error is now reported.
- **`avocado build` lists every stale install layer in one run.** It checks the SDK, each extension and each runtime and prints one fix command, and stamp fix commands are listed in dependency order.

### Fixed
- **Unsupported `var.compression` fails before provisioning does any work.** The value is probed with `mkfs.btrfs` first, so it errors before Docker is primed or the var image is touched.
- **`avocado build` names compile sections it will not run.** It warns once per `sdk.compile` section that no extension, runtime kernel or runtime package references.
- **A build volume still used by another tree is refused.** A copied project tree no longer silently shares the original's volume, and a moved tree gets a warning.
- **`runtime install` warns when a top-level `kernel.package` is ignored.** It applies to a runtime with no `kernel:` entry, where the package was silently not installed.
- **`enable_services` errors give the right fix.** A unit from the rootfs,
  such as `systemd-networkd.service`, still fails the build. The error now
  says that rootfs units are not supported yet. As a workaround, it gives
  the overlay link to ship for each `WantedBy=` and `RequiredBy=` target of
  the rootfs unit, and warns that nothing checks that the rootfs provides
  the unit. A unit with no `WantedBy=` or `RequiredBy=` now gets the drop-in
  path that can add one, and the error no longer claims an `[Install]`
  section the unit does not have. The schema text for `enable_services` now
  says only what the build supports.
- **`enable_services` finds more units and reads `[Install]` as systemd
  does.** Unit and drop-in paths that go through absolute symlinks now
  resolve inside the sysroot, not in the build container. An empty
  `WantedBy=` or `RequiredBy=` clears the targets set before it, and a key
  with whitespace before it or around the `=` is read.

### Added
- **`avocado rubicon list` and `show` take `--output json`.** `show` prints one
  board: `name`, `label`, `address`, `hub` (`{"kind": "local"}` or
  `{"kind": "connect", "vm", "vm_name"}`), `vm_instance`, `status`, `state` and
  the hub's `info` record. `status` is the one word to parse (`online`, `busy`,
  `offline` or `unknown`); `state` is a one-line human summary for display.
  `list` prints `{"rubicons": [...], "connect_error": ...}`, where
  `connect_error` says why `--via auto` could not reach Connect, else `null`.
  stdout carries the JSON alone; errors go to stderr. `show --output json`
  never starts the avocado-vm.

### Changed
- **`avocado rubicon list` is one short line per board.** Columns are NAME,
  LABEL, ADDRESS, HUB, STATUS (`online`, `busy`, `offline` or `unknown`) and FW,
  sized to fit. Each output's level and the job queue moved to `rubicon show`,
  which lists the outputs one per line beside the project's wiring.

## [1.2.0] - 2026-11-19

### Added
- **Release override notice.** When `AVOCADO_RELEASEVER` is exported in a
  project that has a locked pin, avocado prints
  `pin ignored: AVOCADO_RELEASEVER is set to <value>; the locked pin <pin> is not used`
  once per run. The override still wins. See docs/releasever.md.
- **`--offline` flag and `AVOCADO_OFFLINE`.** avocado skips its own
  latest-snapshot pointer lookup, the pin HEAD check and the feed preflight,
  and uses the locked pin, printing it once. It gates only those lookups, the
  release check, the add-on check and the Connect token mint;
  `init --reference`, `upgrade`, `vm update`, `connect` and `runtime deploy`
  still connect. An old locked pin installs old packages. With no locked pin on the
  default repository it stops before any request and tells you to run
  `avocado update` online; another `distro.repo.url` proceeds unpinned with a
  notice. `avocado update` and an `org:` feed that needs a token fail with an
  error naming `--offline` instead of connecting. `AVOCADO_OFFLINE` accepts
  `1`, `true` or `yes`. It does not
  make the package manager inside the SDK container work offline: an install
  that needs a remote feed still needs the network. See `docs/offline.md`.
- **`avocado feed index <dir>`.** Writes `<dir>/repodata/` for a directory of
  RPMs by running the host `createrepo_c`, regenerated on every run. It fails
  with an error naming `createrepo_c` when the tool is not on PATH, and naming
  the path when the directory is missing or not a directory. A symlinked
  directory leading back into its own path, which `createrepo_c` would follow
  forever, fails naming the link before the tool runs. See
  `docs/feed-index.md`.
- **Optional `provides`, `epoch` and scriptlet keys in `sdk.compile.<section>.package`.**
  `provides` adds one `Provides:` line per entry, `epoch` sets `Epoch:`, and
  `pre_install`, `post_install`, `pre_uninstall` and `post_uninstall` emit
  `%pre`, `%post`, `%preun` and `%postun`. A `%` is escaped so rpm reads it
  literally. See `docs/sdk-package.md`.
- **A snapshot pin identity covers the feed URL, and a pinned rebuild
  mentions newer snapshots.** A recorded pin now remembers the repository URL
  it came from (trailing slashes ignored), so pointing the config at a mirror
  or another feed with the same release and channel warns that the pin does not
  match instead of reusing a snapshot ID that repository never issued. When
  only the URL changed, the warning names the new feed URL. Lock files written
  before the URL was recorded still match. A pinned rebuild also prints one
  line naming the pinned and latest snapshots and pointing at `avocado update`
  when the channel has moved on; a failed lookup prints nothing.
- **`rewrite_loopback` on a package feed.** Setting it to `true` on a
  `repos:` feed served from `localhost` or `127.0.0.1` maps the loopback host
  to an address the build container can reach. The CLI detects host networking
  from the container arguments the run uses: when the container shares the
  host's loopback, the URL is kept as written. Detection ignores
  `--network=host` on Docker Desktop and under the avocado VM, where loopback
  is the VM's own, so the rewrite still applies there. The per-feed key
  overrides detection, and the distro feed and built-in feeds refuse it. The
  distro feed's address and the host-gateway entry follow the arguments docker
  actually receives, so a `--network=host` given only on the command line keeps
  a loopback distro URL, and a `--container-arg` that replaces the config's
  arguments drops a `--network=host` set there. Variables in the arguments are
  expanded and `sdk.<target>.container_args` is honoured. A package feed reads
  the same arguments from the project configuration, without the command line,
  so install and build keep stamping the same address.
- **`avocado init --minimal` for feeds that lack the default extensions.** The
  generated project leaves out the `avocado-ext-dev`, `avocado-ext-sshd-dev`
  and board BSP remote extensions and keeps only the local application
  extension, so a first build against such a feed does not fail on dependency
  resolution. Plain `avocado init` is unchanged.
- **`avocado install` and `avocado sdk install` check feeds before
  downloading.** A feed preflight probes each URL feed's repository metadata
  (and the extension repository when an extension needs it) from the host
  before anything is fetched. An unreachable feed or one with no metadata fails
  fast with an error naming the feed and the reason, instead of a dnf error
  from inside the container. A path feed is checked on disk. The probes run
  once per target even though `install` also runs the SDK install, and are
  skipped with `--runs-on`, where dnf runs on the remote runner. A feed with
  TLS verification disabled is not probed, and a warning says so. `fetch`,
  `ext fetch`, `ext install`, `runtime install`, `rootfs install` and
  `initramfs install` run the same check before they download. The
  dnf passthrough commands (`sdk dnf`, `runtime dnf`, `ext dnf` and `sdk run`)
  and `update` do not probe feeds. Where a command accepts `--runs-on`, the
  skip is reported once.
- **The `docker` client no longer has to be installed.** `avocado` now talks
  to the Docker daemon itself, over the Engine API, wherever it used to run
  the `docker` command, so a host that reaches its daemon through an
  avocado-vm needs nothing from Docker installed. `DOCKER_HOST` and the
  current docker context are honoured as before. The `docker` command is
  still what runs for `avocado container dev`, for `--runs-on` remotes, on
  Windows, with a `--container-tool` other than `docker`, and when
  `DOCKER_HOST` is an `ssh://` or TLS endpoint. Set `AVOCADO_DOCKER_CLI=1` to
  use the `docker` command everywhere, as before.
- **`container:` names the common container settings.** `sdk` and each
  provision profile take a `container:` block with `privileged`,
  `network_mode`, `volumes`, `devices`, `extra_hosts`, `cap_add` and
  `environment`, spelled as Docker Compose spells them. `container_args`
  still works and is still the place for any flag without a key; where both
  set the same thing, the block wins.
- **`avocado ext clean --skip-compile`.** Cleans the extension sysroot and
  its stamps, and leaves the `sdk.compile` sections it uses as they are. By
  default `ext clean` still runs the clean script of each section.

- **`avocado rubicon` and provisionable bundles.** `avocado rubicon` lists
  the Rubicon boards reachable from here (this machine's VM and the org's
  VMs), runs a project's run profiles (`rubicon.run.<name>`) on a board,
  opens or watches a DUT's serial console, claims boards for the Connect org,
  updates their firmware, and shows hub queues, waits in them and cancels
  jobs. `avocado provision --pack` writes a provisionable bundle, `--bundle`
  provisions from one, and `--rubicon` provisions through a hub's Rubicon;
  `connect upload --provisionable`, `connect bundle` and `connect provision`
  do the same through Connect. A hub job's SDK container sees only its own
  board's USB buses, and `provision --interactive` is for a person at the
  board's console.
- **`avocado vm` on Windows.** The avocado-vm boots under QEMU with WHPX, the
  built-in Docker Engine client talks to it, and `provision` runs through it.
  The workspace share uses SMB and needs a one-time elevated setup, so treat
  it as a preview.
- **`provision --dry-run`.** Runs every guard of a profile and writes
  nothing, by exporting `AVOCADO_PROVISION_DRY_RUN=1`. It is refused for a
  profile whose stone manifest does not declare `config.dry_run: true`.
  On a Linux host running Docker directly, provision scripts also get a
  read-only copy of the host's mount table at `AVOCADO_PROVISION_HOST_MOUNTS`,
  so a profile can refuse to write a mounted disk. It is unset on Docker
  Desktop, with `--runs-on` and under the avocado-vm, so a profile cannot rely
  on it.
- **`AVOCADO_PROVISION_FORCE`.** Provision scripts see `1` under `--force`
  and `0` without it, so a script can require a terminal confirmation before
  an erasing flash unless the operator already confirmed.

### Changed
- **`avocado install -r <runtime>` scopes its SDK step to that runtime.** The
  SDK step installed SDK dependencies and target-dev compile packages for the
  extensions and compile sections of every runtime for the target. It now
  scans only the named runtime and the extensions they `depends_on`, as the
  extension and runtime steps already did. The shared target-sysroot only gains
  packages under `-r`: another runtime's packages are never treated as removed,
  and a sysroot that must be wiped is reinstalled for every runtime. A runtime
  that is not defined for the target is an error. Without `-r`, and for
  `avocado sdk install`, nothing changes.
- **New projects require CLI 1.0.0 or later.** The `avocado init` template's
  `cli_requirement` is now `>=1.0.0` (was `>=0.41.0`). Pre-release builds such
  as `1.1.0-dev` still satisfy it.
- **`sdk dnf`, `ext dnf` and `runtime dnf` pass each argument to dnf as
  given.** They were joined with spaces and run by the container shell, which
  split them again and expanded them. An argument containing `$VAR`, a glob or
  `&&` now reaches dnf literally instead of being interpreted, as `sdk run`
  already does.

- **`provision --env KEY=VAL` also fills `{{ env.KEY }}` in avocado.yaml**,
  ahead of the caller's environment. It used to reach only the provision
  container, so a run whose shell did not also export the variable (a Rubicon
  hub replaying a provision) rendered it empty. A hub replay of
  `provision --bundle` gets the same values.
- **An empty extension `version` fails like a missing one.** `ext build`,
  `runtime build`, `ext image` and `ext package` carried on with an empty
  version (for example `'{{ env.APP_VERSION }}'` with the variable unset), and
  deploy then skipped the extension. The error says when a templated version
  is empty because its variable is unset.
- **`sdk install` cleans the target-sysroot when the kernel pin changes.** The
  old kernel's packages stayed beside the new kernel's, so out-of-tree modules
  could compile against the wrong headers, and two per-kernel
  `kernel-devsrc` packages conflict outright.
- **A failed `ext fetch` of a short commit hash says so.** It suggests the
  full 40-character hash, or a branch or tag, instead of only "couldn't find
  remote ref".

### Fixed
- **A runtime's `stone_manifest` in the project can be bundled.** `provision
  --pack`, `connect upload --provisionable` and `--rubicon` refused it as
  outside `$AVOCADO_PREFIX`. The bundle now carries the file and the replay
  writes it back at the same path, never through a symlink.
- **A bundle pins the runtime its pack resolved.** A runtime picked with
  `AVOCADO_RUNTIME` was lost on the hub, so `{{ avocado.runtime }}` resolved
  to `default_runtime` there and named other extensions. The bundled config
  sets `default_runtime` to the runtime the pack resolved.
- **`provision --bundle` refuses `--container-arg`, `--dnf-arg`, `--out`,
  `--force` and `--target`.** The replay carries none of them and dropped
  them without a word.
- **`avocado connect auth login` works over ssh.** The browser redirects to
  a local port on the machine running the CLI, which a laptop's browser can't
  reach when the CLI runs on a headless host. The CLI now also takes the URL
  from the browser's address bar pasted at its prompt, whichever comes first.
- **`avocado clean` removes `.avocado/overlay-staging/`.** Preprocessed
  overlays, which can hold rendered templated secrets, stayed on disk after a
  clean until that overlay was next built. They are removed on every clean,
  including with `--skip-volumes`.
- **`deploy -d` refuses a device string with shell syntax in it.** The user
  and host were pasted into the deploy script that runs in the SDK container, so
  `-d '$(cmd)'` ran `cmd` there. The user may now hold only letters, digits,
  `.`, `_` and `-`, and the host only those plus the `:` and `%` of an IPv6
  address, or a bracketed IPv6 address (`[::1]:2222`, `[fe80::1%eth0]`);
  neither may start with `-`. The script also escapes both values.
- **Whitespace at the edges of a quoted container value is kept.** A
  `container.environment` value such as `PASSWORD: 'secret '` reached the
  container as `PASSWORD=secret`. Only unquoted whitespace around an entry is
  dropped now.
- **A `--rm` container's exit code no longer depends on the daemon's event
  history.** The engine client starts the container only once its events
  subscription is live. If the events go quiet, it inspects the container,
  so a lost `die` event ends the wait instead of leaving it open. A container
  that is still running is still waited on.
- **`avocado connect` commands honor `AVOCADO_CONNECT_TOKEN` and
  `AVOCADO_CONNECT_URL`.** They used to read only `credentials.json`, so they
  could send the saved profile's token to the saved profile's server while
  you meant another. Now the token, when set, replaces the saved profiles,
  at `AVOCADO_CONNECT_URL` or else `https://connect.peridio.com`, as feeds
  already do. A URL without a token uses only the saved profiles for that
  server, and fails naming both servers when there are none. `auth login`,
  `logout`, `status`, `connect init` and `deploy --connect-sign` still use
  the saved profiles, and the env token is never written to disk.
- **`credentials.json` is owner-only.** `avocado connect auth login` wrote
  it `0644`, readable by every user on the host. It is now `0600` in a `0700`
  directory, and a looser file or directory is tightened on the next save.
- **An HTTP 429 from a package repository is now reported as one.** dnf
  reports a repository's `429 Too Many Requests` as "No more mirrors to
  try", which reads as a broken repository. When a run fails, the CLI now
  checks once whether the repository is answering 429 and, if it is, says so
  with how long to wait. A failed package-extension fetch is checked the
  same way. Resolving the latest snapshot reports a 429 the same way instead
  of as a bare HTTP error.
- **A failed run's summary no longer calls the steps it never reached "up to
  date".** After `sdk bootstrap` failed, for example, `sdk packages` and
  `rootfs install` printed with a check mark and `(up to date)`. Steps after
  the first failed one now print `(skipped: earlier step failed)` with no
  check mark; steps before it keep `(up to date)`. Steps that had started
  but not finished when a step failed, which printed no line at all, now
  print `(not finished: a step failed)`.
- **Build volumes survive Docker daemon changes.** Commands refuse when the
  volume recorded in `.avocado-state` is missing from the current daemon,
  instead of silently starting over in an empty volume. The error says the
  volume was either deleted (for example by `avocado vm reset` or a Docker
  data purge) or is on a different daemon, names the daemon (the avocado-vm
  under VM routing), and points at `avocado clean` to start the project over.
  `avocado vm reset` and `avocado vm rebuild --reset-data` print the same
  `avocado clean` advice. Cleanup removes a volume whose project's state file
  names a different volume only when that volume exists on the same daemon,
  so a volume that may belong to another daemon is kept.
- **`avocado load --force` removes the volume it replaces.** It used to leave
  the previous build volume on disk.
- **The offline pin, offline unpinned and `pin ignored` notices show under
  the progress display.** `sdk install`, `ext install` and `runtime install`
  dropped them, so an offline run gave no sign which pin it used, and an
  overriding `AVOCADO_RELEASEVER` went unmentioned. They now print on stderr
  above the task list.
- **`sdk package` rejects a `requires` entry holding a newline.** The entry
  was written into the spec unchecked, so a newline added spec lines of its
  own. A newline or other control character now fails naming the section and
  the entry, as `provides` already did, and a sub-package's `requires` under
  `split` fails the same way, also naming the sub-package. A `%` macro in
  `requires` still expands.
- **An unchanged compile section no longer runs on each extension build.**
  `ext build` writes a stamp for each `sdk.compile` section it runs, at
  `.stamps/sdk/<arch>/compile/<section>.stamp`, and skips the section when
  the stamp is current and the section's build directory exists. The stamp
  hashes the section config, the compile script, the `package_files` of
  every extension that names the section (with their target overrides
  resolved), the SDK settings and the repo the container uses, the SDK
  install and compile-deps stamps, and the lock pins of the SDK and the
  target sysroot. The skip needs `package_files` on each of those
  extensions: without a list of sources, an edit to a source file would not
  move the hash. A section always compiles, as before, when an extension
  that names it has no `package_files`, when a `package_files` path or glob
  directory is or holds a symlink, when a glob matches nothing (such as
  `./src/*.c`), when `sdk.container_args` or the `sdk.container` block
  passes anything other than `--privileged`, `--network=host`,
  `-v /dev:/dev`, `-v /sys:/sys` and env flags with a value
  (`-e CFLAGS=-O2`), when there is no lock file, or when the CLI runs from
  a directory other than the project and there is no `src_dir`. With `-v`,
  the build says how to get the skip when `package_files` is missing.
  `avocado sdk compile` always runs, and `--no-stamps`, `ext clean` and
  `sdk clean <section>` remove the section stamp.
- **`ext build` no longer skips over inputs it cannot hash.** An extension
  with a package that has both `compile` and `install` is always rebuilt,
  and its compile step decides whether the compile can be skipped. The `ext
  build` hash does not read the SDK image, the lock pins or the host state
  the container args pass, so its skip could ship a binary built against an
  old library. An extension with a `post_build` hook is rebuilt when a
  `package_files` path or glob directory is or holds a symlink, when a glob
  matches nothing, when an override sets `package_files` or `source`, or
  when the CLI runs from a directory other than the project and there is no
  `src_dir`.
- **Named rootfs entries and `target-<name>:` overrides apply everywhere the
  rootfs is read.** A rootfs written as named entries
  (`rootfs: { default: { overlay: ... } }`) had its `overlay` ignored at
  install, its `post_install` hook and `image:` settings ignored at the image
  step, and a lone entry not named `default` lost its `filesystem` and
  `permissions` when a `target-<name>:` block sat beside it.
  `target-<name>:` blocks under `rootfs:` changed the image but not the
  installed packages or overlay. Every rootfs reader (install packages and
  overlay, the image step's filesystem, hook, permissions and `image:`
  settings, and the install, image and runtime build stamps) now reads one
  resolved node: install takes the default (or only) entry, and a runtime's
  image step takes the entry its `rootfs: <name>` names. A `target-<name>:`
  block beside the named entries applies over the selected entry, and the
  entry's own `target-<name>:` block applies over both; package maps and
  `image:` merge key by key, while `overlay` and `permissions` replace the
  base's whole, so a target's long-form overlay no longer inherits the base's
  `mode`. Package maps merge whether they are spelled `packages` or
  `dependencies`. A `target-*` or `kernel-*` key beside named entries is never
  an entry, so a runtime referencing one is rejected; `kernel-<spec>:` blocks
  under `rootfs:` are flagged as ignored. The config schema and
  `avocado config validate` accept these rootfs shapes. A flat `rootfs:`
  section without matching target overrides hashes exactly as before.

- **A bare `vm start` boots the source last chosen.** After any
  `vm update`, a `vm start` following `vm start --vm-source <dir>` booted the
  older managed install instead.
- **The VM's docker tunnel comes back whenever the VM is awake.** Resumed by
  anything but a Docker connection (`vm shell`, or the desktop waking it), the
  idle-exempt docker lane failed until the next build, and the supervisor
  never idle-paused that VM again.
- **The rootfs keeps package-owned directories under `/boot`.** Emptying
  `/boot` also removed mount points such as Jetson's `/boot/efi`, so its
  mount failed on every boot and the system came up degraded.
- **Runtime builds no longer print `ERROR: zoned: unable to stat`.** The var
  image is truncated before `mkfs.btrfs` instead of removed; the build had
  succeeded anyway.
- **A rate-limited package-extension fetch reports the HTTP 429**, like the
  other dnf runs, instead of only "No more mirrors to try".

### Security
- **Dependency updates for RustSec advisories:** `quinn-udp` 0.5.16
  (RUSTSEC-2026-0538), `anyhow` 1.0.104 (RUSTSEC-2026-0190), `rustix` 1.1.6
  (RUSTSEC-2026-0486) and `tokio` 1.54.1 (RUSTSEC-2026-0386).

## [1.1.0] - 2026-11-11

### Added
- **Per-target distro overrides.** A `target-<name>:` block inside `distro:`
  now applies to that target (it was silently ignored), so one board can stay
  on another release or channel:
  `distro: { release: 2026, target-raspberrypi0-2w: { release: 2024 } }`. A key
  the block sets replaces the base key whole, in the loaded config and in
  `{{ config.distro.* }}` / `{{ avocado.distro.* }}` (the SDK image tag
  included). `update --target` resolves the snapshot from that target's feed.
- **`runtimes.<r>.var.initial_os_rollback`** (default `true`). `false` leaves
  the OS bundle out of the provisioned var image, which saves its size; a
  rollback to the provisioned OS is then not possible on the device. The
  signed manifest and OTA are unaffected, and var-staging keeps the bundle for
  Connect uploads.

### Changed
- **Extensions rebuild once after upgrading**, because the build hash gained
  the sysroot tree as an input. Switching runtimes rebuilds the extension into
  that runtime's tree, and an extension with a `compile`/`install` package and
  no `package_files` rebuilds on every build.
- **`enable_services` on an extension without `confext`** is reported as a
  warning, not under an `[ERROR]` label: it was never fatal.
- **`ext build` and `config validate` reject a `"` in `on_merge`,
  `on_unmerge` and `modprobe` entries, and a `modprobe` word starting with
  `-`.** avocadoctl runs these lines on the device with no shell, so an inner
  quote would reach the command, and `nvidia -r` would unload the module. A
  config that built on 1.0.0 can fail here: remove the quotes. A `modprobe`
  entry takes a wider set of parameters than before, such as
  `force_probe=*`.

### Fixed
- **`ext build` escapes hook and `modprobe` entries.** They were written raw
  into the generated build script, so `$(...)` or a backtick ran in the build
  container and a `"` broke the release file. Entries that worked before are
  written byte for byte the same.
- **A `modprobe` change rebuilds the extension.** A change to only the
  `modprobe` list, or to any build key only in a `target-<name>:` override,
  reported "up to date" and kept the old release file.
- **`ext build` warns about `modprobe` on an extension without `sysext`.**
  Only the sysext release file carries it, so the modules never loaded.
- **`enable_services` accepts a template instance** such as
  `wpa_supplicant@wlan0.service`. `ext build` failed with "no such unit" even
  when the extension shipped `wpa_supplicant@.service`; it now links the
  instance to its template, as `systemctl enable` does. An instance whose
  template the extension doesn't ship (one from the rootfs, such as
  `serial-getty@.service`) still fails, and the error now says to ship the
  link in the overlay instead.
- **`ext install` then `ext build` works in a project with one runtime**
  (including the implicit `default`). `ext install` filled only the
  per-target sysroot, and `ext build` then refused with "no package
  database". This broke the shared extension CI on 1.0.0. `ext install` now
  takes `-r/--runtime` and otherwise uses the sole or default runtime, and
  `avocado install <pkgs> -e <ext>` and `avocado uninstall <pkgs> -e <ext>`
  fill that same runtime sysroot.
- **Bumping an extension's version leaves only the current release file.**
  Every earlier version's `extension-release` file stayed in the sysroot and
  shipped, and the device ran each one's `AVOCADO_ON_MERGE` hook.
- **A re-provision no longer reuses a larger, stale var image.** `mkfs.btrfs`
  wrote into the existing file without shrinking it, so the var kept the size
  of the largest one ever built in the project.
- **`--sdk-arch` reaches `ext image` and the provision version query.** On an
  arm64 host with an x86_64 SDK, `build --sdk-arch x86-64` failed at the
  extension image step (`mkfs.erofs: command not found`).
- **`connect runtimes list` shows draft runtimes.** It filtered to published
  ones, so a runtime uploaded a moment ago looked missing.
- **`avocado-ext-cli` builds again.** Its packaged source left out `schemas/`,
  which the CLI includes at compile time.
- **`config validate` no longer shows env values.** A mapping key written as
  `{{ env.X }}` put X's value in the error path (`path` in JSON output and the
  dotted path), so a tool showing the result could leak a token. Paths now
  show the template, and messages hide every env value interpolation read,
  including its JSON-escaped form.
- **`avocado install` keeps extension sysroots when a runtime reinstalls
  clean.** Removing a package from `runtimes.<rt>.packages` made the runtime
  install delete `runtimes/<rt>`, extension sysroots included, right after
  the extension step wrote them. `build` then stopped with "has no package
  database", and another `install` reported the extension up to date.
- **The SDK install no longer moves the container's own tools.** nativesdk
  postinsts ran `update-alternatives` against the container image's registry,
  which moved names it shares with the SDK (`uname`, `mkdir`, `mv`, ...) out
  of `/usr/bin`, the cause of "command not found" in later steps. The
  registry now lives in the SDK.
- **`ext build` no longer skips a stale sysroot.** An edit to a source an
  `install` script copies did not change the build hash, and one runtime's
  build stamp let another runtime's tree skip (`build -r rt-a`, then
  `build -r rt-b` reported "up to date" with files missing).
- **A release's `SHA256SUMS` verifies every archive.** The Windows checksum
  had no trailing newline, so it ran into the next line and
  `sha256sum -c SHA256SUMS` failed for the Windows and Linux (gnu) archives.
- **Releases open the Homebrew tap bump as a pull request.** The tap only
  accepts reviewed changes, so the release's direct push failed and the
  formula fell behind.

## [1.0.0] - 2026-10-28

### Added
- **Add-on feeds by name: `distro.feeds: [ros2-jazzy]`.** A `distro.feeds`
  entry that `repos:` does not define names an add-on the distro feed
  publishes for the target, and needs no URL. It enables two repos off the
  distro feed's base URL, releasever and TLS settings (`ca`, `tls_verify`,
  `AVOCADO_REPO_CA`, `AVOCADO_REPO_INSECURE`): the target half `<name>` at
  `target/<target>-<name>`, used by target installs and the SDK's target
  sysroot, and the SDK half `<name>-sdk` at `sdk/<target>-<name>`, used by the
  SDK host. Its position in the list is its dnf priority, like any other feed.
  Before anything is recorded in the lock, the CLI checks the name against the
  channel's `targets.json`, and under a snapshot pin that the pinned snapshot
  has both halves, and refuses one the target does not publish, giving the
  nearest published name
  ("did you mean"), the add-ons the target does publish, and the other targets
  that carry it. When `targets.json` cannot be read it warns and lets dnf
  report what is missing. A name close to one `repos:` defines is refused as a
  typo, and `<name>-sdk`, `ext` and `<name>-ext` are not add-on names.
- **`boot_config` and stock overlays for device-tree delivery.** An extension
  can list `boot_config` lines (one `key=value` each, such as
  `dtparam=i2c_arm=on` or `usb_max_current_enable=1`) for the settings an
  overlay source cannot express, and a `device_tree_overlays` entry may omit
  `src` to name an overlay the BSP already ships. The BSP delivery hook receives
  both in `overlays.manifest.json` (still `version` 1; new `boot_config`,
  `boot_config_claimed_by` and per-overlay `stock` fields). A hook that does not
  claim `boot_config` fails the runtime build instead of ignoring the lines. The
  SDK compile wrapper is installed only when an overlay has a `src`; the
  delivery hook is installed for any of the three. A `boot_config` key must be an
  identifier (so `[gpio4=1]` and `#x=y` are refused), `dtoverlay=` is refused in
  favor of a `device_tree_overlays` entry, and conflicting values for one key
  produce a warning.
- **A board can say which boot settings it delivers.** A BSP that ships a
  delivery hook may also ship `usr/libexec/avocado/boot-settings.json`
  (`{"version": 1, "kinds": [...]}`, kinds `dt_overlay`, `dt_overlay_stock`,
  `boot_config`, `kernel_args`). When it is there, a runtime build that
  declares a hook kind the board does not list fails at the start of the
  build script, before the extension images, rootfs, initramfs and FIT are
  built, naming every such kind and the kinds the board supports; a file it
  cannot read fails the build too. A kind id this CLI does not know draws a
  warning that points at the board's file and is otherwise ignored. The file
  stays `version` 1 for additive changes; only a breaking change increments
  it. With `kernel.cmdline` or `kernel.cmdline_extra` set and `kernel_args` not
  listed, the build warns that
  the setting may be ignored and carries on. A board with no file behaves as
  before. The error for a board with no hook now names the declared kinds
  instead of saying only "device-tree overlays". The file ships in the hook
  package, which `sdk install` adds only while an extension declares overlays or
  `boot_config`, so the kernel-arguments warning appears only for such projects,
  and a project whose `avocado.lock` pins an older build of the package keeps
  the check off until the lock is refreshed. A hook can still refuse one
  declaration after the early check, since the file lists kinds and not every
  restriction.
- **SBOM extension scopes carry a stable image id.**
  `ext:<runtime>/<name>` scope elements carry the image id and sha256 from the
  runtime's build manifest, and `rootfs`/`initramfs` carry
  `os_build_id`/`initramfs_build_id` once `runtime var-image` has run.
- `avocado config schema` prints the avocado.yaml JSON Schema this CLI uses.
- `avocado config validate` checks an avocado.yaml without building: YAML
  parse errors, every schema violation, and the loader's own checks are
  errors, and keys the CLI ignores are warnings. `-c -` reads stdin, and
  `--output json` prints `{ok, errors, warnings}`. It exits 1 when there are
  errors.
- `avocado connect upload --no-sbom` skips SBOM generation.
- `avocado connect runtimes list` gains an `SBOM` column: `indexed`,
  `pending`, `failed` or `none`, and `?` against a server that does not report
  it. `--output json` carries it as `sbom_state`.

- **Warnings for avocado.yaml keys the CLI ignores.** A misspelled or retired
  key (`extentions:`, `ext:`, `sdk.host_uid`) prints a warning with a "did you
  mean", and so does a one-block section whose keys are all misspelled, which
  is otherwise read as a named entry. Warnings go to stderr and never fail a
  load; under `--output json`, `config show` carries them in a `warnings`
  array. The JSON Schema now lives in this repo, and `avocado init` adds a
  `yaml-language-server` comment so editors validate against it.
- **Git works on `/opt/src` in a linked worktree.** The SDK container mounts a
  linked worktree's git common dir at the path git resolves, and passes
  `gc.worktreePruneExpire=never` so a gc in the container cannot prune the
  host's other worktrees. A worktree with submodules, a `.git` pointer that is
  not a linked worktree git writes, or a common dir outside `/opt`, `/Users`,
  `/home` or the avocado-vm share gets a warning and no mount. A repository
  with `extensions.relativeWorktrees` needs git 2.48 in the SDK; the 2024 SDK
  ships 2.44 and the CLI warns. A `GIT_CONFIG_PARAMETERS` in the environment
  or `sdk.container_args`, in any `-e`/`--env` form, is merged with the CLI's
  own settings and no longer replaces them.
- **`kernel.cmdline_extra` reaches the kernel on FIT machines.** The runtime
  build writes it into every FIT configuration node as
  `avocado,cmdline-extra`, covered by the FIT signature. A value holding `"`,
  `\`, `#`, `&`, `'` or a newline is refused, and setting it without
  `signing.fit_key` or `signing.fit_unsigned` fails the build.
- `avocado provision --list` shows each profile's input fields (type,
  required or optional, label, description) with an `--env NAME=<value>` hint.

### Changed
- **`avocado build` and `avocado deploy` now flag when a plain, locally-signed
  deploy will be rejected.** In a Connect project with a signing key
  whose `server_key` differs from that key, `build` bakes a Level-2 anchor that
  trusts the Connect server key for update metadata, so a key-local `deploy` is
  rejected on the device; `build` now warns and points to `--connect-sign` or a
  sideload-capable image (set `server_key` to the signing key's own public hex).
  When `server_key` already equals the signing key, every role collapses onto
  that one key and both commands stay silent. `deploy` warns only when the
  server key differs from the local key. The Level-0 `build` path, the normal
  server-managed setup, now reads as an info line rather than a warning. No
  change to what gets signed or baked.
- **`avocado connect upload` sends the runtime's SBOM through the same upload
  path as its images, one per uploaded image, instead of inline in the create
  request.** A server that does not accept SBOMs is unaffected, and a failed
  SBOM upload never fails the runtime upload. `--output json` reports each one
  as an `sbom_fragment` event.
- `avocado sbom` keeps every distinct build of a package, so two builds with the
  same name, version and release in one image are both listed. The document
  namespace now covers each package's RPM header, so the namespace and every
  package `spdxId` differ from rc.5 for the same image.

- **`avocado init` defaults new projects to `release: 2026`** (channel `edge`)
  and the `avocadolinux/sdk:2026` image.
- **Target package scriptlets get OE's offline-install environment.** `D` and
  the `*OFFLINE_ROOT` variables point at the sysroot, so `$D`-relative
  postinst writes land in it and not in the SDK container. Images now carry
  what an OE build of the same packages has: systemd's `nsswitch.conf`
  entries, `/usr/lib/clock-epoch` and `/etc/shells` entries. `depmod` runs
  once after the rootfs and initramfs installs, as OE does. The first install
  after the upgrade reinstalls the rootfs and initramfs once.
- Main install and build steps reuse the per-command session container
  instead of starting a fresh `docker run` each. Set
  `AVOCADO_NO_SESSION_CONTAINER=1` to turn this off.

### Removed
- `AVOCADO_UPLOAD_NO_SBOM=1`; use `avocado connect upload --no-sbom`.

### Fixed
- **Build hooks get the kernel the lock pins, not the first one staged.**
  `$AVOCADO_PREFIX/kernel` keeps a directory for every kernel ever installed,
  and `avocado build` exported `AVOCADO_KERNEL_IMAGE` (and `avocado kernel
  image` printed) whichever sorted first, so after a pin moved, a hook such as
  a UKI rebuild could package an old kernel whose modules the rootfs does not
  carry. Both now use the rootfs kernel pin from the lock and also export
  `AVOCADO_KERNEL_VERSION`. A build fails if the pinned kernel is not staged
  while others are, or if nothing is pinned and more than one is staged.
- **A project that switches to Connect Level 0 no longer ships its old trust
  anchor.** Level 0 bakes no `root.json`, but the build's var staging persists,
  so a `root.json` from an earlier signed or sideload build stayed in the var
  image and the device trusted that key instead of the one Connect delivers at
  claim time; `connect upload` likewise sent the earlier build's content
  delegation. A Level 0 or Level 1 build now removes both. `connect.org` and
  `connect.server_key` are also build inputs now, so adding or changing either
  rebuilds instead of reusing images made under the previous trust level.
- **`avocado save` and `avocado load` now route through the avocado-vm.** On
  macOS they reached the local Docker daemon instead of the VM that holds the
  build state, so `save` archived an empty volume the daemon created on the spot
  and reported success, and `load` filled a volume the next build never used.
  `load` also streams the volume into the container instead of bind-mounting a
  host temporary directory the VM cannot see, and now restores file owners,
  hardlinks and special files as saved; before, every file came back owned by
  the user who ran `load`.
- **A kernel `compile:` section reached through a top-level `kernel:`
  reference is now marked active.** A runtime may set `kernel:` to a
  bare string that names an entry in the top-level `kernel:` map, a form the
  config schema blesses. `find_active_compile_sections` read only the inline
  `kernel.compile` mapping, so when `kernel:` was a string the section was never
  collected and its `packages:` (for a from-source kernel, `kernel-dev` and
  `kernel-devsrc`) were never installed into the target sysroot. The compile
  script then failed later on a missing base `.config`. The scan now resolves a
  string `kernel:` through the top-level map before reading `compile`, the same
  lookup `resolve_runtime_kernel` already uses. The inline mapping form and the
  `packages.<pkg>.compile` form are unchanged.
- **Cold `avocado install` no longer fails under session-container reuse.**
  #343 let main and ext steps share one per-shape session container.
  The cold SDK host-package install runs nativesdk post-install scriptlets whose
  `update-alternatives` calls leave the container's own `/usr/bin` coreutils
  symlinks dangling, so a later step that reuses the container fails its
  entrypoint with `uname: command not found`, then `Failed to clean sysroot` and
  `One or more tasks failed`. The SDK-install phase now runs each step in its own
  container (`SdkContainer::session_reuse(false)`), so that damage never reaches a
  shared one; ext, runtime and build steps keep reuse. Setting
  `AVOCADO_NO_SESSION_CONTAINER=1` is no longer needed for a clean cold install.
- **`avocado update` and `avocado fetch` now route through the avocado-vm.**
  Both start a short-lived SDK container (`update` drops the install
  stamps, `fetch` re-fetches repo metadata), but neither command was in the
  VM-routing set, so on macOS the container start went to the local Docker
  socket and failed. For `update` the snapshot pin still advanced and the
  failure only printed at INFO, so the run reported success while the stamps
  still read current and the next `avocado install` skipped dnf; `fetch` failed
  outright. Both now route like every other command that starts a container.
- **An extension's `target-<name>:` overrides now apply to
  `device_tree_overlays` and `boot_config`.** Every reader of the two keys used
  the extension's base value, so a declaration under `target-<name>:` was
  dropped without an error, and a base declaration reached every target, with
  no way to keep `boot_config` off a board whose hook does not support it. The
  SDK install, the runtime build input hash and the build section now read the
  per-target value, the same one `ext build` and `ext image` use. As with every
  override, a target's list replaces the base list.
- **The initramfs build id now reads its own packages and matches across
  runtimes that share a config.** The derivation ran `rpm -qa` with no
  `--dbpath`, so rpm read the SDK default database (0 packages), not the
  initramfs database at `/var/lib/rpm`. Two results followed: the id did not
  move when a package version changed, and rpm wrote a stray database into the
  initramfs sysroot. Only runtimes built after the first one shipped that stray
  file, so two runtimes with the same config got different initramfs images and
  ids. The query now uses `--dbpath /var/lib/rpm`, the same as the rootfs. Every
  initramfs build id changes once.
- **`avocado build -r <rt>` works right after a plain `avocado install` on a
  project with more than one runtime.** A plain `install`
  populated only the per-target extension sysroot. In rc.5 a `build -r <rt>`
  for a project with two or more runtimes then built empty extension images;
  with the package database check above, it stopped on each package extension
  with
  "its sysroot for runtime '<rt>' has no package database. Run 'avocado install
  -r <rt>' first", even though `avocado build` (all runtimes) passed on the same
  volume. A multi-runtime `install` now seeds each runtime's per-runtime
  extension sysroot from the per-target install, so `build -r` finds a populated
  tree. A single-runtime project was never affected. The seed runs when an
  extension is actually installed, so a volume built before this change keeps
  its empty per-runtime sysroots until the next real install reaches that
  extension; run `avocado install -f` to seed them in one pass. A targeted
  `avocado ext install <ext>` or `avocado install -e <ext>` refreshes only the
  shared per-target tree, so it now drops that extension's per-runtime copies
  and `build -r <rt>` reports "run 'avocado install -r <rt>' first" instead of
  shipping the stale copy.
- **Builds through the avocado-vm on macOS are much faster.** On one ROS 2
  project, `avocado install` went from 23 to 5 minutes. Every syscall in the
  VM is about 7x faster, and reading files from the project about 700x.
  Three causes, all fixed in the CLI:
  - The CPU idle state the CLI adds to the VM's device tree was a power-down
    state, which QEMU's HVF cannot enter. The guest counted every idle entry
    as a failed suspend, which slowed every syscall and file share request
    about 10x and kept 1 to 4 host cores busy at idle. The state is now a
    standby state that is never entered. Idle host CPU is about 2%.
  - The project share is mounted with `cache=mmap` and `msize=512000`. Before,
    file reads and writes went as one 4 KiB request per page: reading 256 MiB
    took 63 s, now 0.09 s. Edits made on the Mac still show up in the VM at
    once.
  - Containers no longer run bindfs on top of the share under the VM, which
    made file operations 2 to 18x slower. The share already stores new files
    as the Mac user. Project files now show the Mac UID inside the container,
    so the CLI passes git `safe.directory=*` in those containers (as bindfs
    did, every project repo is trusted), and runtime `var_files` copied from the project
    are made root's before the var partition is built. Set `AVOCADO_HOST_UID`
    to get bindfs back.

  Run `avocado vm stop && avocado vm start` once after the upgrade: a running
  VM keeps the old settings until it restarts. Linux hosts are not affected.
- **`repos:` feeds work on macOS with the avocado-vm.** The per-run feeds
  directory was made in `$TMPDIR`, which the VM does not share, so a `path:`
  feed failed with a read-only mount error and a `url:` feed was not seen by
  dnf. Under the VM it is now made in `.avocado/tmp/` in the VM workspace
  (`~/.avocado/tmp/` by default). Other hosts keep `$TMPDIR`.
- A loopback feed URL (`localhost`, `127.0.0.1`) under the avocado-vm now
  reaches the Mac. `host.docker.internal` maps to the QEMU host address
  `10.0.2.2` and not to `host-gateway`, which is the VM.
- The feeds directory is removed when the CLI exits. Before, it stayed after
  every run, with any feed passwords in its `.repo` files. Ctrl-C removes it
  only when a session container is running. Interactive commands (`sdk dnf`,
  `ext dnf`, `runtime dnf`) have none. The next run that uses feeds removes
  directories that an interrupted or killed run left.
- A `path:` feed outside the avocado-vm workspace now fails early with a
  message that says to set `AVOCADO_VM_WORKSPACE`.

- **OS updates from projects with two or more runtimes no longer roll back.**
  Rootfs and initramfs image stamps were per target, so a second runtime
  reused its old image. The bundle took its build id from the shared sysroot,
  which held the last-built runtime's id, so avocadoctl rolled the update
  back with `AVOCADO_OS_BUILD_ID mismatch`. Stamps are now per runtime, and
  the id comes from the os-release inside the shipped image. The build fails
  when the bundle's expected id does not match. Images rebuild once after the
  upgrade. Rebuild any multi-runtime bundle made with rc.4 or rc.5.
  Regression in 1.0.0-rc.4.
- **An exact version pin in avocado.yaml wins over a stale lock entry.** When
  the locked version does not match an exact pin, the install uses the pin
  and re-locks, including when the extension would otherwise be skipped as
  "up to date". `*`, globs and matching pins keep the lock. `avocado unlock
  -e <ext>` also clears the extension's runtime-scoped entries.
- **Parallel extension installs no longer revert each other's lock entries.**
  A save now does a three-way merge against the lock it loaded, so each
  install writes only the entries it changed.
- **Files dropped from an overlay are removed from the sysroot.** Extension,
  rootfs and initramfs overlays, and `enable_services` links, used to persist
  after removal from the config. `ext build` (extension overlays and
  `enable_services` links) and `avocado install` (rootfs and initramfs
  overlays) record what they placed and remove what is gone, printing
  `Removed /<path>`. After a rootfs or initramfs overlay edit, run `avocado
  install` before `avocado build`. A package-owned path is kept with a notice.
  The first run after the upgrade only records.
- **Overlays no longer strip setuid/setgid from package files.** The overlay
  merge no longer runs `chown -R` over the sysroot. Only paths the overlay
  creates become root-owned, and existing directories keep their mode. An
  overlay directory that lands on a symlink or file is refused. An overlay
  file over a sysroot symlink now replaces the link instead of writing
  through it.
- **Images no longer link the bare `getty@.service` template.** The offline
  systemctl enables a template's preset instances or its `DefaultInstance`,
  never the template itself, and reads preset instance lists. Sysroots
  reinstall once.
- **`ext install` checks the rpm database, not the directory, before
  skipping.** An empty or half-seeded extension sysroot is installed instead
  of reported "up to date", and a failed first transaction removes the seeded
  database. `ext build` refuses a package extension whose sysroot has no
  package database, so empty extension images are no longer shipped
  silently. Without a TTY, a failed task prints its error message.
- **Rootfs verity off no longer deletes the BSP's verity placeholder.** The
  dm-verity tree is written to `rootfs-verity/` outside the dnf install root,
  so verity-off builds on i.MX targets pass `stone validate`.
- **Rootfs verity with no initramfs fails the build** instead of booting the
  feed's FIT without the root hash, unverified.
- **A failed `sdk run` command exits non-zero.** An unknown `-r` is refused,
  and `sdk run --rm false` keeps its container on Ctrl+C. A failed clean
  before a runtime reinstall aborts the reinstall.
- **`provision` fails when the SD card write is not confirmed.** Answering no,
  or having no terminal, used to print success, write the stamp and exit 0.
  `--force` never skips this confirmation.
- **`deploy` no longer hangs or reports a stale success.** SSH keepalives end
  a dropped session in about 15 s. Ctrl+C stops the deploy container, and a
  repo server left by an earlier run is refused rather than served to the
  device.
- **`sdk dnf`, `sdk run`, `sdk compile`, `ext build` and `build` use the feed
  snapshot `avocado.lock` pins**, as `install` does. `sdk run` passes named
  feeds, except with `--detach` or `--runs-on`, where it warns.
- **`cli_requirement: "=1.0.0"` no longer accepts 1.0.0-rc builds.**
- `permissions:` fixes: no leading comma in a group's member list, membership
  matched by whole name, a user without `gid:` takes its first group's GID
  (or gets a private group), and a group that exists with another GID fails
  the build.
- `clean -f` succeeds when the recorded volume is already gone, and waits for
  removed containers to release the volume.
- A git extension `ref` that is a tag or commit SHA is fetched directly. A ref
  that does not exist now fails instead of silently building the default
  branch.
- `repos:` feeds scoped to `sdk` reach the SDK target sysroot install, so
  `sdk.compile` packages from them resolve.
- Projects with `src_dir` and the config in a subdirectory: TUF staging is
  written, and package extensions merge.
- A pinned PREEMPT_RT kernel whose version extends the stock kernel's
  installs.
- erofs images use `$AVOCADO_EROFS_BLOCK_SIZE` when the SDK exports it, which
  16 KiB-page kernels such as the Pi 5 need.
- Extension `modprobe` entries are written even when the extension ships no
  `.ko`.
- Under the avocado-vm, capture steps and provision check that the workspace
  share is mounted.
- A `sdk.compile` section with no `compile:` script says so, and five stale
  hints are corrected.
- The schema refuses `fit_key` together with `fit_unsigned: true`, and
  encodes the `var.recovery` rules.

### Security
- **Dependency bumps for RUSTSEC advisories.** `quinn-proto` 0.11.19
  (RUSTSEC-2026-0338 to -0342), `rustls` 0.23.46 (-0346 to -0349),
  `rustls-webpki` 0.103.16 (-0382) and `webpki-root-certs` 1.0.10 (-0383).
  Lockfile bumps only.

## [1.0.0-rc.5] - 2026-09-17

### Changed
- **`avocado install` runs the SDK phase in parallel without `--force`.** The
  sdk packages, rootfs, initramfs and target-dev installs ran one at a time
  unless `--force` was passed, a gate left over from when `--force` was how dnf
  got `-y`. The install DAG, the build DAG and the SDK phase now share one
  parallelism rule: `AVOCADO_PARALLEL_TASKS`, else `min(cpus, 4)`, and `1`
  under `--runs-on`. The install DAG no longer drops to one task when there is
  no renderer (`-v`, CI, `--no-tui`). `sdk install`, `runtime install` and
  `ext install` show the live checklist without `--force`; `-f` on `sdk
  install` and `runtime install` is hidden but still parses. `avocado install
  --force` (reseed every extension) is unchanged. (#275)

### Fixed
- **`avocado build` no longer deletes the i.MX bootloader it then validates
  against.** The build opened by removing `$OUTPUT_DIR/imx-boot*` to clear a
  previous build's re-keyed bootloader. `$OUTPUT_DIR` is the runtime directory,
  which is also the runtime's dnf install root, so the glob took
  `avocado-img-bootfiles`' own `/imx-boot` and its variants with it — and the
  stone manifest shipped by that same RPM names exactly those files. Every
  `imx8mp-evk` and `imx93-evk` build failed in `stone validate` with two files
  not found, on a fresh project, with no working state to regress from and no
  recovery: a reinstall is a no-op, because dnf still considers the package
  installed. A re-key now writes to `$OUTPUT_DIR/rekeyed`, a directory the build
  owns and clears wholesale, and that directory is searched ahead of the runtime
  dir so a re-keyed image still shadows the BSP's. Regression in 1.0.0-rc.3
  (#224).
- **`runtimes.<rt>.stone_include_paths` accepts more than one path.** The value
  was joined with a space and read back with `IFS=':'` by every
  `avocado-build-<target>` hook, so a second path reached stone as part of one
  `-i` argument naming a directory that does not exist. Silently: one path
  worked, two did not. The CLI now joins with `:` and its own var-image reader
  splits on `:` to match the hooks.
- **`avocado install --dnf-arg` no longer makes a project unbuildable.** An
  extension install that passed `--dnf-arg`, or ran with
  `sdk.disable_weak_dependencies`, deleted the extension's install stamp after
  installing successfully — the install hash does not cover either option, and
  dropping the stamp was how a later plain install was kept from skipping the
  reinstall. But `ext build` hard-requires `ext/<name>/install.stamp`, so every
  extension failed with "dependencies not satisfied" on every build, and the
  fix the error advertised (`avocado ext install <name>`) deleted the stamp
  again. The stamp is now written and marked `nonstandard_options` instead,
  and only `ext install`'s own fast path reads the mark: it declines to skip on
  one. An install that runs a transaction also drops that extension's build and
  image stamps, since `ext build`'s hash is config-only and its skip would
  otherwise fire over a sysroot the transaction changed. Regression in
  1.0.0-rc.4 (#260).
- **A stamp path is now one shell word, whatever the component is called.** An
  extension or runtime name is a YAML key and is not constrained to shell-safe
  characters. The generated scripts that write and remove a stamp interpolated
  it raw, so a name holding a quote escaped the command and ran in the SDK
  container. `$AVOCADO_PREFIX` is still expanded, and the rest of the path is
  single-quoted.
- **`ext build` no longer reports "up to date" for an extension whose content
  comes from a `post_build` hook.** The build input hash folds the hook's own
  bytes, never the bytes it copies, so an edit to the source a compile section
  builds left every input unmoved. `ext build` skipped the extension, `ext
  image` rebuilt from the stale sysroot, and `deploy` shipped it — every
  command exiting 0, with nothing anywhere to say the artifact did not hold the
  code just compiled. An extension with a hook is now rebuilt unless it
  declares `package_files`, which is folded and so does describe the source.
  The declaration counts only when it is really folded: the fold needs a
  package that names a compile section and a source the host can see, so a
  `package_files` list on a package- or git-sourced extension promises nothing
  and is treated as absent. A hook declared under a `target-<name>:` override
  never counts, since `ext build` merges those overrides and the hash does
  not.
- **`avocado ext build` no longer fails with `Failed to walk` and an empty
  path.** `--config` defaults to the bare `avocado.yaml`, whose `Path::parent()`
  is `Some("")`, not `None`, so every `parent().unwrap_or(".")` fallback was
  skipped on exactly the default input. The crash surfaced in the
  `package_files` glob walk (any extension with a glob in `package_files`,
  `avocado-ext-cli` included). A shared `config_file_dir()` treats the empty
  parent as the current directory at 13 sites. Regression in 1.0.0-rc.4
  (#265). (#274)
- **A package-sourced extension that declares a compile script builds
  again.** After the extension compiled and installed, `avocado build` failed
  with `Config names avocado-cli-compile.sh but it does not exist under` and
  an empty path: the stamp hash tried to fold a script the host cannot see
  (package and git sources unpack inside the SDK volume) by falling back to
  the project root. The compile script is now skipped when the extension has
  no host-visible content root, as `post_build` and `install` already were;
  the extension still invalidates by its resolved version from the lock.
  Reaches every extension consumed as a package, which is how the `ext-*`
  repos ship. Regression in 1.0.0-rc.4. (#271)
- **`kernel.cmdline` / `kernel.cmdline_extra` reach the platform build hook
  again.** #264 resolved a merge conflict by deleting the build-side export
  that #252 added, so from 1.0.0-rc.4 the documented field was inert on any
  target that bakes the command line into a UKI at build time (qcs6490:
  rb3gen2, rubikpi3); only the provision hook still saw it. Both `runtime
  build` and `runtime provision` now export through one helper, and a
  `tests/kernel_cmdline_wiring.rs` guard fails if either call site goes
  missing. The value is resolved for the target, so a `target-<name>:`
  override of the command line, at the runtime or the top level, is honored
  where before it was silently dropped. `cmdline` together with
  `cmdline_extra` is now an error naming the two keys instead of two exports
  the hook had to reconcile. The runtime build stamp covers the command line,
  so an edit to it alone invalidates the build. (#277)

### Security
- **`cryptoki` 0.12.1 for RUSTSEC-2026-0286** (out-of-bounds read decoding
  the PKCS#11 allowed-mechanisms attribute). Lockfile bump only. (#278)
- **The extension source symlink guard is armed on the default config path.**
  `ExtSourceReader` requires a resolved symlink to stay under the extension
  root, because a `type: git` tree is third-party content. With the empty
  root above, `canonicalize("")` failed, the check fell back to the raw root,
  and `Path::starts_with("")` is true for every path, so a symlink to anywhere
  passed. The reader now normalizes an empty root to `.` itself, with a test
  that fails if the guard is disarmed. (#274)

## [1.0.0-rc.4] - 2026-09-15

### Added
- **Named package feeds: `repos:` and `distro.feeds`.** A project can pull from
  any mix of the public feed, a mirror, a third-party RPM repository and a
  directory of RPMs on disk. `repos:` defines feeds; `distro.feeds` orders and
  enables them, and position is the dnf priority, a strict override, so a local
  build placed ahead of the distro feed shadows it. `stages:` scopes a feed to
  `sdk`, `rootfs`, `runtime`, `ext` or `initramfs`; `path:` feeds are
  bind-mounted read-only and loopback URLs are rewritten so a locally hosted
  feed is reachable from inside the container; credentials come from
  `{{ env.X }}` references and are refused inside a URL; TLS settings are per
  feed. The CLI identifies itself to feeds through the dnf User-Agent as
  `avocado-cli/<version>;key/<id>;tier/<n>`. The resolved feed set is written
  to `.avocado/feeds/<target>.json` and folded into the build stamps, so
  changing a feed invalidates the sysroots built from it. (#241)
- **Private organization feeds (`org:`), materialized once per invocation.**
  `repos: { acme: { org: acme } }` has the CLI exchange its Connect credential
  for a short-lived feed token and inject it into the generated repository
  file; the token is never a build input, only the organization and a
  `connect://<org>/<path>` locator are recorded. Errors name the remedy: not
  logged in points at `avocado login`, a 403 means the account is not entitled,
  a 404 means the deployment does not serve feed tokens yet. Feeds are resolved
  and minted once per invocation rather than once per container, so a build
  mints one token instead of five and every step shares one container shape.
  Until the server side ships, `org:` fails closed with a clear message. (#243)
- **The lock records the feed set per target, and each package's origin.**
  `targets.<t>.feeds` lists the feeds a target resolved against, in priority
  order, with the source as configured rather than as the container saw it and
  a content digest for on-disk feeds; each locked package carries the repository
  it came from. The set is replaced, not merged, so a dropped feed leaves the
  lock, and a changed order is reported with the old and new sequence. Built-in
  repositories are excluded. (#244)
- **`avocado login`**, a top-level shortcut for `avocado connect auth login`.
  Both spellings share one argument set and neither routes through the
  avocado-vm. Logging in is what raises the feed rate limit and unlocks private
  feeds. (#242)
- **`kernel.cmdline` and `kernel.cmdline_extra` in project config.** `cmdline`
  replaces the board's kernel command line outright; `cmdline_extra` appends to
  it. Both resolve per runtime with a top-level fallback and reach the build and
  provision hooks as `AVOCADO_KERNEL_CMDLINE` / `AVOCADO_KERNEL_CMDLINE_EXTRA`,
  so `isolcpus` or `earlycon` no longer need a Yocto rebuild. (#252)
- **`avocado hitl` is a managed NFS server: `start`, `status`, `stop`, `logs`,
  `sync`.** `start` runs a detached, named, labelled container
  (`avocado-hitl-<target>-<project hash>`), resolves the export root through
  `readlink -f` because ganesha refuses a symlinked export, waits for ganesha to
  report initialised, and fails, quoting the CRIT lines and stopping the
  container, when an export did not load; a second `start` reports the running
  server and its connect hint instead of duplicating it. `status` lists every
  server on the machine, `stop` removes this project's or all of them, `logs`
  shows the server log on demand, and `sync` re-runs the extension lifecycle on
  a device after a rebuild. The old foreground behaviour remains as
  `hitl server` / `start --foreground`. (#258)
- **`avocado install` skips extensions that are already up to date.** Every
  extension install stamp is read in one container call before installing; an
  extension whose stamp matches the current input hash, whose sysroot is present
  and whose lock pins exist is skipped without a dnf transaction. Only shell-safe
  extension names take the fast path; anything else installs normally. A second
  `install` with nothing changed is a no-op instead of ~26 s of redundant
  transactions. (#260)
- **`avocado sbom` now emits a `software_Sbom` per runtime and per extension,
  not only one for the whole device.** Connect needs something
  narrower than "everything on the device" to ingest, and each SBOM now says
  whether it describes what is running or what was built.

  More elements in the one existing document rather than a file each, for the
  same reason `avocado sbom` already writes one document: a package in both
  `rootfs` and a runtime is one package in two places, and a scanner unioning
  files would count it twice. A runtime's SBOM roots itself, `rootfs`,
  `initramfs`, the shared `includes` root and every extension it carries; every
  extension gets one of its own as well, including a legacy `ext:<name>` and a
  remote `includes:<name>` — neither names a runtime, so no runtime's SBOM
  claims them. A nested-layout remote extension is the other way round: it
  installs into the shared `includes` root and keeps no database of its own, so
  it appears under that one name or nowhere, and every runtime claims it rather
  than none. With
  `--include-sdk` the build-host scopes get one too, typed `build` rather than
  `deployed`. Nothing mints new elements: the added lists only reference ids
  the device-wide document already emits. A group whose own defining scope is
  empty is left out, since a document named for it would name nothing.

  The pre-existing device-wide `software_Sbom` is unchanged apart from the
  same plain-language `comment`, and is still the first in `@graph`.
- **`avocado build` produces the deployable set *and* the OTA payload;
  `avocado provision` builds the var image.** *(Breaking: `build` no longer
  produces the var image.)* The split is by consumer: anything an OTA requires
  is at the tail of `runtime build`, anything only provisioning consumes is at
  the start of `provision`.

  So the build tail keeps the `avocado-build-<target>` hook, `stone bundle`, the
  `os_bundle` manifest patch and the re-sign after it. On UKI platforms that hook
  *is* the kernel and initramfs, and `os-bundle.aos` is the OTA payload — not a
  provisioning artifact. Verified that no provisioning script reads the bundle:
  `avocado-provision-<target>` and the UFS flow both inject raw images.

  `provision` builds the var image and primes Docker into it, which is all that
  is genuinely provisioning-only. A pipeline that runs `avocado build` and then
  flashes will find no var image; run `avocado provision`, which produces it.

  `stone bundle` needs a var partition size because platform manifests declare
  `var` as `expand: "true"` with no size, and it fails hard without the
  `--partition-size` override. The var image does not exist at build time, so the
  size is declared from the staged tree with headroom. That number reaches only
  the bundle, an OTA never repartitions, and the partition expands at provision
  time — but if a provision-from-bundle path is ever added it becomes real and
  must come from the image.

  The two halves live in `commands/runtime/var_image.rs` behind one context,
  which is the set of things a portable provisioning bundle has to carry — what a
  later `avocado provision --bundle <path>` would source from a bundle.

### Changed
- **Installs no longer prompt, and `--force` no longer means "don't prompt".**
  `avocado install`, `ext install`, `runtime install` and `sdk install` apply
  the package set `avocado.yaml` and `avocado.lock` already declare, so dnf's
  confirmation offers no decision: approving it changes nothing and declining
  it leaves a half-configured sysroot. All four now pass `-y` unconditionally.

  Previously `-y` was passed only under `--force`, which conflated two
  unrelated things and made the documented invocation the expensive one.
  `--force` *also* clears every extension's sysroot and drops its build and
  image stamps, so anyone passing `-f` merely to skip the prompts — which is
  what our own material tells people to do — discarded all built extension
  content and paid a full rebuild on the next `avocado build`, every
  iteration. Measured on a four-extension project: `install -f` then `build`
  skipped 2 of 10 steps and took 10.2s; without `-f` it skips all 10 and takes
  6.6s.

  `--force` now means only what its name says: reinstall from scratch. Existing
  scripts and docs using `-f` keep working, but should drop the flag — its help
  text now says so. `sdk dnf`, `ext dnf` and `runtime dnf` are unchanged: they
  pass their arguments to dnf verbatim and still prompt, which is the right
  behaviour when a person is driving dnf directly.

  No opt-out flag was added. An interactive confirmation cannot be answered
  usefully in CI or under the TUI, and the dnf pass-through commands already
  cover reviewing a transaction by hand.
- **`--output json` no longer implies `--force`.** It did, because the TUI
  renderer was gated on `--force` — dnf could prompt without it, and the
  renderer made the prompt invisible — and because `docker run -it` fails
  where no terminal is attached. Both reasons are gone: installs now always
  pass `-y`, and `utils::interactivity` decides the container's stdio flags
  from what the environment can actually support. With `--force` meaning
  reinstall from scratch, keeping the coercion would have turned every request
  for machine-readable output into a full rebuild. The renderer is no longer
  gated on `--force` either, so an interactive `avocado install` gets the live
  checklist without asking for a rebuild to see it.

  Installs also no longer ask the container for a PTY. They used to run with
  `-i` only; the new stdio decision granted `-i -t` to any step declaring
  itself interactive, which put the terminal into raw mode under the TUI and,
  on macOS through avocado-vm, failed a plain `avocado install` with
  `unable to set IO streams as raw terminal: interrupted system call` while
  `install -f` (which never asked) worked. With `-y` unconditional there is
  nothing to answer, so the five install sites declare `interactive: false`.
  `sdk dnf`, `ext dnf`, `runtime dnf` and `provision` keep their terminals.
- **Ctrl-C removes the session containers it started.** `atexit` does not run
  for a signal, so an interrupted run left containers parked and holding the
  project volume until the next invocation swept them by pid. A SIGINT handler
  now reaps them and exits 130. It is armed lazily, from the moment this process
  first creates a session container and only then: registering a SIGINT handler
  suppresses the default terminate-the-process disposition for the whole
  process, and commands that never create one of these — `container dev` in
  particular, which drives its engine shutdown off the same signal — must keep
  the Ctrl-C behaviour they have.
- **Session container creation no longer blocks the async runtime.** The
  registry held one global lock across `docker ps`, `docker run -d` and the
  mount `docker exec`. `install` runs its steps in parallel, so every step
  waiting for a container parked a tokio worker on that lock; with enough of
  them nothing else could be polled, including the scheduler's `select!` —
  whose Ctrl-C branch then never fired, so the command sat there and could not
  be interrupted. The map lock is now held only long enough to hand out a
  per-shape slot, creation happens under that slot's own lock (so two callers
  wanting one shape still create exactly one container, and callers wanting a
  different shape are not blocked at all), and the blocking work runs inside
  `block_in_place` so the worker's queue moves to another thread.
- **Every container the CLI starts now goes through the session container, not
  just build steps.** Eight sites started their own `docker run` outside the
  reusable path. The worst was reading an extension's `avocado.yaml` out of the
  SDK volume: config composition re-reads every extension discovered so far
  after each fetch, so an `sdk install` of a project with three remote
  extensions did that 24 times, each a ~0.52s container start for a ~5ms `cat`
  — 12.9s of a 19s command. The registry is now synchronous, so callers that
  run before any async context (the config reader) can reach it, and
  `SessionContainers::volume_container` / `volume_exec` give anything that just
  needs a volume mounted a shared container keyed on the volume spec and image.
  Routed: the config reader, `ext checkout`'s three volume probes and its
  `docker cp`, `profiles`' stone-manifest read, `save`'s `du` and `tar`, and
  `host_copy`, which now `docker cp`s straight out of a running container
  instead of creating and removing one per file. That also removes the
  `busybox` and `alpine:latest` dependencies from those paths in favour of the
  project's own SDK image, which is local already. `avocado load` deliberately
  keeps `busybox`: it restores a project's config as it runs, so the SDK image
  is not known yet and may not be pulled. On `sdk install` for a three-extension
  project this is 31 container starts down to 6, and 23.3s down to 9.0s.
- **Session container teardown is registered with `atexit`.** Nine call sites
  reach `std::process::exit` directly and never return to `main`, so the
  explicit teardown there missed them — a failed `sdk install` leaked two
  parked containers. Rust runs `atexit` handlers for those paths and for a
  normal return, so one registration covers every exit, including ones added
  later. A signal that kills the process still skips it; that is what the
  existing pid-based sweep is for.
- **Build steps exec into a reused per-shape container instead of starting a
  fresh one each time.** Every step was its own `docker run --rm`, and profiling
  a no-op `avocado build` put 71% of all container time in startup alone: the
  run itself costs ~0.52s before the command begins, against ~0.045s for an
  `exec` into a container that is already up. Steps whose container *shape* —
  image, platform, mounts, devices, capabilities, `container_args` — is
  identical now share one detached session container per shape, created on
  first use and removed when the process exits (including the `print_and_exit`
  path, which never returns to `main`). The environment is taken from the
  generated `run` argv rather than from the caller's `env_vars`, so an exec
  sees exactly what the equivalent run would have; the mount block is dropped
  from the exec's prologue because the session container already ran it, and
  re-running bindfs would stack a second mount. Detached, interactive and named
  steps keep their own `docker run`, as does anything under `--runs-on`, whose
  remote path never reaches this logic. Any failure to create or reach the
  session container falls through to the run that would have happened anyway,
  and `AVOCADO_NO_SESSION_CONTAINER=1` disables the reuse entirely. On a no-op
  `build` this moves 13 of 20 steps onto `exec`, cutting time spent inside the
  container tool from 13.8s to 8.7s; wall clock goes 11.9s to 10.7s, the
  smaller share because steps run concurrently and some of that startup was
  already overlapped.
- **Reading an extension's config out of the SDK volume uses the project's own
  SDK image, not `busybox`/`alpine`.** The volume's host mountpoint is
  unreadable under rootful Docker and inside the macOS/Windows VM, so this
  fallback is the normal path — it ran 33 times in one `install` + `build`
  cycle, each one a container start on a third-party image the project does not
  control and may have to pull. The SDK image is already present because every
  other step needs it. The busybox/alpine chain remains only for the case where
  no config is available to name an image, and a `sdk.image` still carrying
  `{{ … }}` is treated as unavailable rather than run as a literal.
- **`runtime build` reuses the rootfs and initramfs images when nothing they
  depend on has changed.** Each image section now has a stamp whose input is
  the install step's tree digest plus the resolved image config — filesystem,
  kab args, verity, permissions, `post_install` content, and the runtime's
  `var`/`version`/inline `rootfs`/`initramfs` keys including per-target
  overrides, so a per-target `var.encrypt: true` can never skip the initramfs
  that must carry its marker. When the stamp is current and the image and its
  `.exports` file both exist in the volume, the section is replaced by sourcing
  the exports the last full build recorded; everything downstream sees the same
  variables. The image digests join the runtime build's own input, so the
  first build after upgrading re-stamps the runtime once (its inputs gained
  the two digests); it is stable from the second build on. On the dogfood
  project this is most of the remaining build time once extension steps skip.
- **`ext build` and `ext image` skip when nothing they read has changed.** Each
  step now reads its own stamp in the batch stamp read it already does for its
  preconditions, and probes for its output in the same round-trip. When the
  stamp is current for every input computed now — config, the compile and
  install scripts' content, the `package_files` source tree, the overlay, and
  for `ext image` the digest `ext build` recorded — and the output is present,
  the step reports "up to date" and returns before any container work. The
  stamp is left as it is. A source edit under a compiled extension reaches the
  input hash and is never skipped over; a rebuild that changed no bytes stops
  at `ext image`, which reads the same unchanged digest. `--no-stamps` disables
  the skip along with everything else. `avocado build` on a project where one
  extension changed now rebuilds one extension.
- **Stamps now record what a step produced, and the next step's input depends
  on it.** `STAMP_VERSION` moves 3 → 4. `ext build` records a digest of the
  built sysroot (sorted NEVRA set plus a tree hash of everything the image
  would carry, package-manager state pruned); `ext image` records its image's
  sha256; `rootfs install` and `initramfs install` record the digest of the
  installed tree, overlay included. `ext image` folds the build digest into its
  input, and `runtime build` folds every required extension's image digest into
  its own. The effect is that a rebuild which changes no bytes — a recompile to
  the same binary, a `touch` — stops at the first step whose output is
  unchanged instead of cascading into a re-image, a new `image_id`, a new
  manifest and a fresh upload. It is also the half of fingerprinting that
  covers inputs the host cannot see: a `source: {type: git}` extension's files
  live in the SDK volume, and its tree digest is what notices they changed.
  The digest is computed in the container that writes the stamp; a stamp
  whose digest is empty or not hex is refused rather than written.
- **Stamps now hash the files a build reads, not just the paths that name
  them.** `STAMP_VERSION` moves 2 → 3; every existing stamp reads as stale once
  and rebuilds. Newly folded: compile-script content (`sdk.compile.<n>.compile`,
  reached through `packages.<pkg>.compile`), `packages.<pkg>.install` scripts,
  `kernel.install`, the `package_files` source tree of a compiled extension
  (patterns expanded with `globstar` semantics), `version: {file}` content,
  runtime `var_files[].source` content, `permissions` (rootfs, initramfs and
  top-level), rootfs/initramfs `image` (kab args, dm-verity), runtime
  `signing`, `sdk.container_args` and `src_dir`, and the extension keys the
  build turns into unit wiring (`enable_services`, `on_merge`, `sysusers`,
  `kernel_modules`, `users`, `groups`, …). Editing Rust source under a
  compiled extension's `package_files` now invalidates its build; flipping
  `rootfs.image.verity` now invalidates the runtime build.
- **A declared script that does not exist is an error at the stamp check**,
  not a `"missing"` sentinel. The sentinel collided — every unresolvable path
  hashed to the same literal, so all remote extensions' `post_build` scripts
  read as identical regardless of content. Files the host genuinely cannot see
  (a `source: {type: git}` extension's, which live in the SDK volume) are no
  longer hashed at all rather than hashed as missing; `source` itself still
  is. A `source: {type: path}` extension's files are hashed under its own
  path, not the project root.
- **`is_current` compares `package_list_hash` strictly.** A recorded hash on
  one side and none on the other is stale, never a match by omission.
- An unreadable directory inside an overlay now fails the stamp check and the
  materialization instead of being silently dropped from both.
- **Runtime builds stop copying and re-hashing every image.** Per build, each
  image was written twice into the volume — once into the runtime directory,
  once into `var-staging/lib/avocado/images/` — and sha256'd twice, by the
  manifest step and again by the TUF hash collection; `avocado deploy` hashed
  them a third time. Images now land in `lib/avocado/images/` by hardlink (a
  copy on a filesystem that refuses the link), the extension copies and the
  rootfs/initramfs work trees use `cp --reflink=auto` (a CoW clone on btrfs
  and xfs, a plain copy elsewhere), and both hash collections read each
  image's `sha256` out of the manifest — computed over the same inode — with
  only `size` still coming from `stat`. A manifest entry whose image is absent
  from `images/` now fails the hash collection instead of being silently
  dropped from the published target list.

### Fixed
- **`avocado build` builds the `depends_on` closure, not just the authored
  list.** An extension reached only through `depends_on` was installed but
  never built or imaged, so it never reached the device: a board came up without
  its core-kit firmware while `install` had reported success. The build
  scheduler and the `ext build` / `ext image` membership checks now share one
  closure, so the set that is built and the set those commands consider part of
  the runtime cannot drift apart. (#253)
- **A package-sourced extension can ship the device-tree overlay it
  declares.** Overlay `src` paths of an extension with a `source:` resolve from
  `$AVOCADO_PREFIX/includes/<ext>` instead of the project bind-mount, and
  `.dtso` sources are collected into the extension package, including those
  declared under `target-<t>:` blocks. Either fix alone still failed: the first
  named a file that was never shipped, the second shipped a file nothing looked
  for. (#254)
- **`runtime build` clears the device-tree overlay staging directory on every
  build.** The clear only ran when at least one overlay was declared, so
  dropping the last overlay left the previous build's `apply-order` and `.dtbo`
  in place and the platform hook merged them into the next image; a core-kit
  build inherited a mezzanine's overlay and the resulting image faulted the
  board in firmware. (#255)
- **The SDK entrypoint reads one `VERSION_CODENAME` line from os-release.** Both
  published SDK images repeat the key, so an unanchored read handed dnf two
  lines and every dnf call failed with `No such command: 2024/edge` whenever
  `AVOCADO_SDK_REPO_RELEASE` was unset. (#240)
- **A kernel version change invalidates every extension's install stamp, and a
  changed kernel pin cleans the sysroot before the reinstall.** The extension
  install hash omitted the kernel, so a validator accepted a stamp written
  against the old kernel and skipped a sysroot that now resolves a different
  module set. The declared `kernel` config and the extension's resolved pin are
  both folded, and the pin is read across lock scopes so `ext install`,
  `ext build` and `ext image` agree on it whichever side resolved a runtime. As
  rootfs and initramfs already did, a changed pin wipes the sysroot so the old
  kernel's module packages cannot linger beside the new ones; a first pin over a
  sysroot that already exists counts as a change, which is the state
  `avocado update` and `avocado clean --unlock` leave behind. The wipe also
  drops the extension's package pins, a failed wipe fails the install instead
  of being stamped over, and the lock is saved once, after the install
  succeeds. `narrow_kernel_for_hash` now resolves the named-map `kernel:` form
  (`default`, or the sole entry) instead of hashing an empty map, which also
  moves the rootfs, initramfs and runtime-build hashes for projects that declare
  their kernel that way. `STAMP_VERSION` moves 4 → 5. (#267)
- **Stamp errors now name the target, docker volume and daemon they searched.**
  Stamps live at `/opt/_avocado/<target>/.stamps` inside the project's docker
  volume, on whichever daemon the process routed to, so a step reported missing
  is usually one of those three differing from the command that wrote it: a
  different `--target`, a different project directory and therefore a different
  volume, or the host's docker rather than the avocado-vm's. The error named
  none of them. Under `--runs-on` the line also notes that the volume stays
  local and is exported over NFS. A stamp that exists but whose JSON does not
  parse is also no longer reported as simply missing: it gets its own section
  with the parse error, rather than being indistinguishable from an absent file.
- `avocado signing-keys create` no longer generates a key before discovering
  the name is taken. A duplicate name is rejected up front, so a repeated
  `create <name> --algorithm rsa2048` no longer leaves an orphaned
  `.key`/`.crt` pair behind, and `--pkcs11-device --generate` no longer
  consumes a slot on the token before failing.
- An extension with a `source: { type: path }` now mounts over an
  `includes/<ext>` left populated by an earlier `package` or `git` fetch of the
  same extension. bindfs on libfuse2 refused the non-empty mountpoint
  (`fuse: mountpoint is not empty`), which made `avocado clean` the only way
  forward.
- A `type: path` source that cannot be resolved now reports the absolute path
  it resolved to, the directory it was resolved against, and the config that
  declared it — and names the directory when it exists one level off, e.g.
  `extensions/foo` for a top-level `foo`.
- **`ext install` now drops the build and image stamps when it clears an
  extension's sysroot.** A clean reinstall (`--force`, a changed dependency, a
  re-seed) removes the sysroot, and the dnf transaction that follows restores
  only packages — the extension-release files, unit wiring and overlay come
  from `ext build`, whose stamp inputs a clean does not change. With the skip
  in place that stamp read as current over a sysroot no longer holding its
  work, so `ext build` skipped and `ext image` shipped an extension with no
  content in it. Found by real-project dogfood.
- **The sysroot digest fails closed and never writes.** A missing sysroot, an
  unreadable file, or any failed pipeline stage now exits non-zero instead of
  digesting nothing into an accepted hash that every downstream step would read
  as "current". The rpm query runs only when the database directory already
  exists — `rpm -qa` on a root without one creates it, inside the tree being
  measured — and `ext build` queries rpm's default dbpath, where `ext install`
  actually records packages, rather than a path that held nothing.
- **The digest's prune list and the extension image's exclude list are one
  list.** `var/cache/ldconfig` and rpm's newer default dbpath were pruned from
  the digest but shipped in the image — bytes no stamp saw. Both now come from
  `package_state_paths()`. Extension images no longer carry `var/cache/ldconfig`
  or `usr/lib/sysimage/rpm`.
- **`runtime build` folds each extension's build digest as well as its image
  digest.** `var_files` are copied out of the built sysroot into the var
  partition and never enter the image, so the image digest alone was blind to
  them.
- **`--no-stamps` removes the step's own stamp.** An unrecorded run no longer
  leaves the previous run's output digest for a downstream step to trust and
  skip over; downstream now either runs with `--no-stamps` too or fails its
  precondition loudly.
- **A stamp from an older format is reported as "stamp format changed
  (vN → vM)"**, not "config hash mismatch", after a CLI upgrade. The heading is
  now "Stale steps:" since the reason names the cause.
- `reload_service_manager` — written into the extension release file — is folded
  into the extension build hash.
- The digest-bearing stamp writer anchors its substitution on the quoted JSON
  value, so a field that happens to contain the placeholder text is untouched.
- Removed the unused `StampOutputs.exports` field.
- **The extension image hash chains on the build digest and folds only what the
  imager reads** — `version`, `types`, `image`, `filesystem`, `var_files`,
  `subvolumes`, the kab keyset when the image is kab, and the exclude list it
  applies. Build-only inputs (`post_build`, overlay, `package_files`) reach the
  image through the tree, and the build digest already says whether the tree
  changed; folding them directly re-imaged on every build-input edit that left
  the tree byte-identical, defeating the cascade stop. A `package_state_paths()`
  change now invalidates every image by itself.

### Security
- `rustls` 0.23.39 -> 0.23.45 for RUSTSEC-2026-0285 (TLS 1.3 handshake
  messages accepted across encryption level boundaries). Lock-only; the
  fix version pulls `aws-lc-rs` 1.16.3 -> 1.18.1 and `aws-lc-sys` 0.40.0 ->
  0.45.0 with it.

## [1.0.0-rc.3] - 2026-09-01

### Added
- **`runtimes.<name>.var.recovery` and `avocado var-key` — an operator-held
  recovery key for the encrypted `/var`.** `var.recovery` names a registry
  secret (`avocado signing-keys create <name> --algorithm hmac-sha256`, a new
  secret key kind) that is a *master*; nothing derived from it enters a build.
  It is stored host-only, outside the signing-keys directory the SDK
  bind-mounts into build containers, so no build hook can read it. A master
  found in the old location is refused with the commands to move it, rather
  than migrated automatically: the move is a rename plus a registry rewrite,
  and a failure between the two would lose the key that opens a fleet's `/var`.
  `avocado var-key enroll <runtime> --device user@host` reads the device's SoC
  UID over SSH, derives that unit's passphrase as
  HMAC-SHA256(master, "avocado-var-recovery\0" || UID) and hands it to `avocadoctl var-key enroll`, which adds it as a LUKS2 keyslot
  (token `avocado-recovery`). `avocado var-key derive <runtime> --uid <UID>
  [--raw]` reproduces it on a bench to recover a unit whose hardware keyslot is
  gone. Once enrolled, the initrd retires the SoC-UID-derived keyslot.
- **`runtimes.<name>.var.hardware`** — `auto` (default: bind to whatever engine
  the machine ships, degrade and report), `caam` / `tpm2` (that engine must
  hold a keyslot; the initrd refuses to boot `/var` on the derived key when it
  is missing), `none` (no hardware keyslot; requires `var.recovery`). Validated
  at config load; an explicit choice rides in the initramfs as
  `/etc/avocado/var-hardware`.
- **`runtimes.<name>.signing.fit_key` — boot-FIT signing from the key registry.**
  Names an RSA PEM key (`avocado signing-keys import <name> --key --cert`, or
  `signing-keys create <name> --algorithm rsa2048`) that the runtime build
  materializes as `FIT.key`/`FIT.crt` for `mkimage`, so a signed boot image is
  reproducible from `avocado.yaml` alone. `signing.fit_unsigned: true` is the
  explicit, mutually-exclusive opt-out. Replaces the interim
  `AVOCADO_FIT_KEY_DIR` / `AVOCADO_FIT_UNSIGNED` environment variables, which
  are no longer read - a hint names the config keys. Registry entries are
  stored as `<keyid>.key` (0600) / `<keyid>.crt`, the key id being the SHA-256
  of the certificate DER; `import` verifies the key and certificate actually
  match and reads the algorithm off the certificate's modulus rather than
  trusting `--algorithm`. ed25519 and PKCS#11 entries are refused for FIT
  signing with a message saying why. With `fit_key` set the build also re-packs
  the feed's bootloader so U-Boot enforces that key
  (`signing.fit_key_in_bootloader`, default true; i.MX8M via the feed's
  `imx-boot-tools/rekey-imx-boot.sh`), so provisioning writes a bootloader
  closed to the project key from the first flash.
- **`runtimes.<name>.targets` — a runtime's target scope, declared as a list.**
  Scope is `targets:` > `target:` > unscoped, and unscoped means every target
  the runtime is built for. `default_target` is never consulted for scope; it
  says what to build when you do not, which is a different question. An empty
  `targets: []` is refused, because it would silently skip every target-scoped
  opt-in on the runtime. `avocado config show` reports the field.

### Fixed
- **`avocado deploy --verbose` no longer fails with "Failed to parse hash
  collection output".** The SDK entrypoint's `[INFO]`/`[WARNING]`/`[ERROR]`
  diagnostics were written to stdout, which the deploy's hash collection and
  the runtime build read back as JSON, so any command that turned them on
  (`--verbose`, or a missing extension mount path, which warns unconditionally)
  corrupted the parse. They now go to stderr.
- **`avocado install` / `rootfs install` / `initramfs install` exit non-zero
  when a sysroot install could not finish.** Three cases previously reported
  success and wrote a current install stamp: the sysroot could not be cleaned
  before a kernel change, the installed package versions could not be read
  back, or the kernel sysroot could not be staged. Each now fails with the
  reason (also emitted under `--json`) and leaves no stamp, so the next run
  repairs instead of reporting "up to date". The lock is still saved whenever
  packages landed, so a failed run cannot leave the kernel pin out of step
  with the disk.
- **`avocado install` follows the feed after `avocado update`.** `update` clears a
  target's version pins so the next install resolves the newest packages, but
  install only ran `dnf install`, which is additive and never moves packages that
  are already in the sysroot — so a rebuilt feed changed nothing until `clean`.
  When no pins are recorded (after `update`, or on a first install) the install
  now runs a `dnf distro-sync` on the sysroot in the same container pass; with
  pins present the lock stays authoritative and nothing is synced.
  `avocado update` also expires the SDK's dnf metadata cache (kept on the
  persistent SDK volume, default 48 h), so a feed whose contents changed under
  the same URL is re-read on the next install instead of days later.
- **`avocado install` follows the feed for the SDK and runtime sysroots too.**
  The same additive-`dnf install` problem the rootfs and initramfs sysroots
  were given a `distro-sync` for. It is invisible for packages the install line
  names, and not invisible for ones that arrive transitively and are therefore
  never named: `avocado-sdk-target` (which owns `stone-<target>.json` and the
  build/provision hooks) and `avocado-img-bootfiles` (which owns
  `tegraflash-tools/`, including `initrd-flash`). Both are exactly what a BSP
  rebuild changes, and both silently stayed at their old version - a rebuilt
  `initrd-flash` never reached the runtime and provisioning kept flashing with
  the old one. Packages the config pins to an explicit version, the kernel
  included, are held out of the sync so it cannot walk them to the feed's
  latest and record the moved version in the lock.
- **`avocado sdk install` after `avocado runtime clean`.**
  `$AVOCADO_EXT_SYSROOTS` is a symlink into the active runtime; cleaning that
  runtime left it dangling, and `mkdir -p` fails on a dangling symlink with
  `File exists` rather than following it - so a routine recovery step died in
  SDK init before installing anything. Runtime install also now checks for the
  seeded `var/lib/rpm` database rather than only its parent directory, so a
  recreated-but-empty runtime tree is re-seeded instead of leaving dnf to
  resolve against an empty database.
- **The platform build hook runs again, before `stone bundle`.** Replacing the
  `avocado-build-<target>` hook call with a direct `stone bundle` invocation
  left the hooks installed but never invoked, removing the only point where a
  BSP can stage an artifact the stone manifest references but no generic step
  produces. On Tegra that is the Android boot image backing the kernel A/B
  partitions, which has to wrap whichever kernel the project pinned and so
  cannot be built in Yocto either; without it a Thor build died with
  `Image file 'boot.img' for artifact 'boot' not found in any input directory`.
  The hook is invoked by absolute path with the SDK's bin on `PATH`, guarded on
  being executable so targets needing nothing extra are unaffected. Requires
  meta-avocado #349.
- **`var.encrypt` is scoped by what the runtime declares, not by
  `default_target`.** Falling back to `default_target` meant a multi-target
  project could encrypt on exactly one target, a `target-<x>:` override of the
  flag silently did nothing because the target filter rejected the runtime
  before the override was read, and setting or unsetting an unrelated
  convenience field narrowed or widened a security opt-in. Scope is now
  declared (see `targets:` above) and one rule answers it everywhere - build,
  install and sign selection included, so a `targets:`-scoped runtime is
  actually built, installed and signed on the targets it names. An opt-in for a
  target outside the declared scope is a loud refusal rather than a plaintext
  `/var`, and editing the scope invalidates the runtime install and build
  stamps.
- **The initramfs build id is actually written into the shipped image.** The
  injection appended `AVOCADO_OS_BUILD_ID` to `usr/lib/initrd-release` and
  `usr/lib/os-release-initrd`, each behind an `[ -f ]` guard - and the shipped
  initramfs has neither: `/etc/initrd-release` is a symlink to
  `usr/lib/os-release`. Both guards failed and the image went out with no
  identity, silently, since 0.28.0. Nothing read it back, so nothing noticed:
  the manifest's `initramfs_build_id` comes from the build environment, not
  from the image. Injection and the build-id strip now render from one list, so
  a file that can be written is always also cleared before the tree hash;
  `/etc/initrd-release` is followed through its symlink, accepting only a
  target inside the work tree that is itself on the list; and a build where
  nothing could be written now fails rather than shipping an anonymous image.
- **`avocado provision --list` resolves its target like every other command.**
  It used its own chain - `--target` then `default_target` - skipping
  `AVOCADO_TARGET`, while the interpolation behind `Config::load_composed` read
  the env var. With `AVOCADO_TARGET` set to anything else, the command
  interpolated its config for one target and read the manifest path for
  another, then blamed the miss on an incomplete SDK install. It now goes
  through `resolve_target`, and the message names the target and what sets one.
- **`avocado deploy` no longer refuses a runtime for rootfs verity.** The guard
  grepped the whole manifest for `root_hash`, but the rootfs verity hash is
  recorded at the manifest's top level and travels in the boot FIT, with no
  sidecar involved. It now checks `extensions[].root_hash` only, as `connect
  upload` already did, so `rootfs.image.verity: true` deploys.

## [1.0.0-rc.2] - 2026-08-28

### Added
- **`runtimes.<name>.var.encrypt: true` — encrypted `/var`.** Opts a runtime
  into a LUKS2 `/var` sealed to the target's hardware key store (OP-TEE fTPM
  on Jetson). The cli adds `cryptsetup-var` to the initramfs and
  `cryptsetup-var-udev` to the rootfs package sets and writes an
  `/etc/avocado/var-encrypt` marker into that runtime's initramfs; first boot
  encrypts the flashed var image in place, so seeded content survives. Unset
  is byte-identical to before. See `docs/features/encrypted-var.md`.
- **`image.verity: true` for extensions and the rootfs.** `avocado ext image`
  and the rootfs build run `veritysetup format` over the finished image and
  emit a hash tree (`<image>.verity`) plus its root hash. Extension root hashes
  land in the runtime manifest (`root_hash`, with the tree stored as
  `<image_id>.verity`); the rootfs root hash goes into the boot FIT as
  `avocado,roothash` and the tree into the machine's per-slot hash partition.
  Requires `veritysetup` in the SDK and the dm-verity kernel option on the target.
  Provisioning carries everything; `avocado deploy` and `avocado connect
  upload` refuse a runtime with verity extensions until they publish the
  trees too.
- **The runtime build assembles the boot FIT** on machines whose feed ships a
  `fit-image.its` template, with this runtime's initramfs (previously a FIT
  machine booted the feed's initramfs), the rootfs root hash when set, and a
  signature with the key `runtimes.<name>.signing.fit_key` names.
- **Inter-extension dependencies via `depends_on`.** An extension can declare
  the extensions it builds on (`depends_on: [weston-base]`, optionally with a
  semver range); the CLI expands the closure everywhere it matters — fetch
  resolves and installs dependencies in one DNF transaction via virtual
  `avocado-ext(<name>)` capabilities, install seeds each dependent's rpmdb
  from its dependency (shared packages de-duplicated), the runtime list
  orders dependents ahead of their dependencies for merge priority, and
  install stamps carry a transitive fingerprint of the whole chain so a
  change anywhere underneath invalidates every dependent. Solver-derived
  dependencies are pinned in `avocado.lock` and replayed on clean checkouts;
  `ext fetch --locked` turns lock drift into an error for CI. An unresolved
  closure (missing dependency, cycle, version conflict) now fails `install`
  outright instead of silently installing a flat, unseeded list.
- **Device-tree overlays compile and deliver during builds.** An extension
  declaring `device_tree_overlays` gets the SDK tooling provisioned at
  `sdk install`, its `.dtbo`s compiled and delivered into the OS bundle at
  `avocado build` through per-BSP delivery hooks (verified on-device on
  Jetson Orin Nano and raspberrypi5).
- **Container Dev Mode.** Host CLI with an embedded registry and a VM push
  path for iterating on container workloads against the dev VM.
- **`--target-board` flag** for board interpolation across build commands.
- **Build commit in `avocado --version`.** The version line now reports the
  commit the binary was built from and its date, following rustc's shape:
  `avocado 1.0.0-rc.1 (abc1234 2026-03-05)`. A bug report now identifies the
  exact build. Builds made outside a git checkout - or inside an unrelated
  one, such as a vendored copy in another repository - keep reporting the bare
  version rather than embedding a commit that is not this binary's. Anything
  parsing this line must read the **second** whitespace-separated field, since
  the last field is now a date.

  **Rollout note.** That instruction only reaches parsers written from here
  on. Every already-released `avocado` reads the remote's version with
  `.last()` over the whole `--version` output, so during the window where an
  older local CLI talks to a newer remote it takes `2026-03-05)` as the remote
  version, fails to parse it, and - on those releases - falls open rather than
  refusing: the minimum-remote-version check is skipped and a date is printed
  as the version. Nothing can be shipped that fixes those binaries
  retroactively, so upgrade the local side first. Moving the build detail to a
  second output line would not have avoided this: the shipped parser splits the
  entire stdout blob, not its first line, so `.last()` still reaches it.
  `avocado-desktop` is not affected - its parser already reads the first line's
  second field.
- **`avocado sbom`.** Emits an SPDX 3.0.1 JSON-LD document describing the
  packages installed in a project — `software_Sbom` with
  `software_sbomType: deployed`, one root per sysroot scope.

  The SDK and target sysroot are excluded: they run on the build host and ship
  nothing, unless `--include-sdk` is passed.

  Each package carries its purl, license expression, supplier, homepage, build
  time, and the sha256 of its rpm header, plus the producing recipe read from
  `SOURCERPM`, so a device SBOM names the recipe behind a package without being
  joined against the build's pkgdata. Yocto license strings are translated to
  SPDX expressions (`&`/`|` to `AND`/`OR`).

  A package's epoch is part of its identity, so it is queried and travels in
  both the version (`1:3.5.6-r0.2`) and the purl's `epoch` qualifier: without
  it `1:2.39-r0.2` and `2.39-r0.2` (different packages by rpm's own ordering)
  would collapse into one element.

  An extension's installroot is seeded with a copy of the rootfs RPM database,
  and those packages are excluded from what the extension reports. The seed is
  identified by RPM install *transaction*: every package of one `dnf install`
  shares an `INSTALLTID`, the seed arrives as whole transactions, and a
  transaction is the seed exactly when every package in it is one the rootfs
  also carries by name. So an extension that installs a package the rootfs
  also has keeps it (its transaction added something new), a rootfs that has
  since upgraded a package does not turn the stale seeded copy — or the rest
  of its transaction — into extension content, and `install --force`, which
  reinstalls the whole rootfs in one new transaction, no longer detaches the
  seed from anything recognisable. The remaining ambiguity is an extension
  transaction holding only packages the rootfs already carries by name: it
  reads as seed, so the extension loses its containment for them, though they
  remain in the document under the rootfs. A seeded scope that reports at
  least as many packages as the rootfs is called out on stderr, since that is
  the shape this subtraction failing takes.

  An extension is described under the runtime that carries it rather than
  beside it: the runtime `contains` its extensions and is the only one of them
  that is a root, so the composition declared in `avocado.yaml` survives into
  the document. A legacy `ext:<name>` scope names no runtime, and an extension
  whose runtime installed nothing of its own has no element to hang from —
  both stay roots rather than being guessed at.

  The document carries the feed it came from: the release, channel, and
  immutable snapshot the lockfile pinned, with an `externalRef` locating that
  snapshot's subtree. Without it the document is unjoinable — nothing would say
  which feed produced these RPMs, so it could not be tied back to the build's
  own SPDX documents or re-resolved later. Only the lockfile's pin is used;
  the config's declared release and channel say what was asked for rather than
  what was resolved, and a channel head moves. An absent or unreadable lockfile
  costs that pointer and nothing else — the inventory itself comes from the RPM
  databases.

  Element ids are derived from the installed set, so the same set produces the
  same document twice running rather than churning under a consumer diffing two
  of them. `created` is the one field a clock would move, so `SOURCE_DATE_EPOCH`
  pins it when set — with it the document is byte-stable and can be referenced
  by content hash; unset or unparseable, it reports the current time, since a
  typo silently dating every document to 1970 is worse than one that is honestly
  not reproducible.

  `avocado sbom` itself never transmits the document — `avocado connect
  upload` does, see its entry below. The command writes the file and, with `-o`,
  points at <https://tools.spdx.org/app/validate/> for anyone who wants the
  reference SPDX tools' verdict, along with the reason to think first: that
  service stores every upload and serves it back without authentication for
  about ten days, and an SBOM is a component inventory of a shipped product.
  Whether a given document can be published is the operator's call, on a
  document they can read first.
- **`avocado connect upload` attaches the uploaded runtime's own SBOM to the
  create-runtime request.** The runtime-scoped slice of the same
  document is sent as `runtime.sbom` on `POST .../runtimes`; `RuntimeParams`
  carries no runtime name for a server to scope an unfiltered one by. Its root
  element is named for the runtime rather than the device, and a runtime that
  installed no packages of its own sends no SBOM at all — the slice still holds
  `rootfs`, so such a document would name the runtime and describe only the
  base system.

  Never allowed to fail the upload. Building it is best-effort: any error
  warns and the field is left off, so a server that does not read it yet
  sees today's request unchanged. If the server refuses the call
  in a way that means this body was refused, the upload retries once without
  it — gated on the status, via a new HTTP status error type, rather than on
  message text. That is `400` and `413`, not any 4xx: the likeliest refusal is
  `413 Payload Too Large`, since ~400 packages of SPDX is megabytes into a body
  that is otherwise kilobytes, while `401`, `403`, `409`, `422` and `429` are
  ordinary outcomes of this API that a smaller body does not fix. A body
  refused mid-write carries no status at all — a proxy over its size cap can
  close the connection rather than answer — so a transport error on the send
  counts too, but a decode or timeout error does not, since the runtime may
  already exist by then. Both notices use
  `print_warning_above`, since `print_warning` is suppressed under
  `--output json` — the one path where a silently SBOM-less upload would go
  unnoticed. The scan's own incomplete-read warnings take the same route, so an
  SBOM short a package raises a `warning` event on the NDJSON stream instead of
  only on stderr. The `--file` host path never builds one: that tarball may have
  been built elsewhere. `AVOCADO_UPLOAD_NO_SBOM=1` skips the build.

### Changed
- **`avocado vm update` migrates state instead of destroying it.** A version
  bump no longer resets the var disk: the host records the pending seed and
  attaches it read-only on the next start (found by btrfs UUID), and the
  guest adopts the release's runtime out of it before extensions merge —
  Docker volumes, image layers and installed SDKs survive the update.
- **`AVOCADO_OS_BUILD_ID` derives from the assembled work tree.** The id was
  an input list (package NEVRAs, then auth files) that missed overlay and
  `post_install` content; it is now `uuid5(ns, PKG_HASH:TREE_HASH)` where the
  tree hash covers exactly what `mkfs.erofs` preserves, taken before the
  identity append, on one shared rootfs/initramfs derivation. Any
  image-affecting change now OTAs. Every existing image re-ids once on the
  first rebuild after this release.
- **`permissions:` users and groups provision in stable sorted order.** They
  were HashMap-ordered, so auto-assigned UIDs/GIDs could differ between
  builds; the first build after this release may assign a different UID than
  the previous build did for users that omit `uid:`.
- **cpio archives are reproducible.** Entry order, inode numbering, and
  mtimes are normalized (`SOURCE_DATE_EPOCH`), matching the erofs side.
- **Rootfs and initramfs images no longer ship package-manager state.** The
  rpmdb, `var/lib/dnf` and `var/cache/dnf` are removed from the staged copy
  before the image is built — measured at ~13MB of a qemux86-64 rootfs and
  14MB of a 123MB initramfs. Nothing on target reads any of it; these systems
  have no runtime package manager. Only the staged copy is touched, so the
  shared sysroot keeps its database and `ext install` / `runtime install`
  still seed their installroots from it. (dnf's own logs never land in the
  staged copy at all — dnf does not prefix `logdir` with the installroot —
  so they need no removal; they live under the SDK prefix.)

  Anything inspecting a built image for installed packages — `rpm -qa` against
  a loop-mounted rootfs, say — needs to query the sysroot or the lockfile
  instead. This is a necessary step toward reproducible images but not a
  sufficient one on its own; archive mtime normalization is separate.
- **Extension images no longer ship package-manager state.** `var/lib/rpm`,
  `var/lib/dnf` and `var/cache/dnf` are excluded from the built `.raw` —
  measured at 13.4M of a 22M `avocado-ext-tunnels` sysroot, against an 8.2M
  `/usr` payload. Nothing on target can read it: sysext and confext merge
  `/usr`, `/opt` and `/etc`, never `/var`.

  Excluded at image time rather than deleted, because `ext image` runs mkfs
  against the live sysroot with no work copy, and later `ext dnf` / `ext
  install` calls still resolve against that database. Configured `var_files`
  patterns are unaffected.
- **VM routing notices moved from stdout to stderr, and go quiet under
  `--output json`.** The Docker-Desktop routing step runs before the command
  dispatches, so its warnings - VM not running, `AVOCADO_VM_DIR` unset, docker
  socket forward missing, stale manifest, plus the non-fatal hiccups from an
  auto-start - used to land on the stdout of whatever command followed.
  `avocado sbom > sbom.json` writes an SPDX document there, so a `[WARNING]`
  ahead of it left a file no consumer could parse. These describe the
  environment rather than the result, so they are now on stderr.

  Under `--output json` they are dropped entirely, matching the upgrade banner:
  the avocado-desktop CLI runner merges stdout and stderr in causal order and
  parses the result, so stderr alone does not make a line safe. **The cost is
  real**: `avocado vm update --output json` no longer reports a failed
  hibernation-supervisor bind at all, and exits 0. Anything that needs those
  diagnostics should run without `--output json`.
- **A skipped remote version check no longer reports as a passed one.** When
  the remote's `--version` output cannot be parsed, `--runs-on` used to print
  `[SUCCESS] Remote avocado version: <whatever it read>`, which is a green line
  for a comparison that never happened. It now prints a `[WARNING]` saying the
  check was skipped, on a path an active renderer or `--json` cannot swallow,
  and emits a `{"event":"warning"}` line on the NDJSON stream so a consumer
  reading only that stream does not render an unqualified green run.
  `--runs-on localhost` reports neither: it is the same machine, so the check
  is skipped with nothing to say rather than asserting a version it never read.

### Breaking
- **`sdk run` passes its argv through literally; the container shell no longer
  re-splits or expands it.** Anything passing a `$VAR`, a glob, or a `&&` chain
  as a single argument and counting on the container shell to interpret it now
  gets that string through as one command word: `avocado sdk run -- 'ls /foo &&
  ls /bar'` no longer runs two commands, and `avocado sdk run -- echo '$HOME'`
  prints a literal `$HOME`. Ask for a shell explicitly instead — `avocado sdk
  run -- bash -lc 'ls /foo && ls /bar'` — which is the form the flags already
  implied and which only works correctly after this change.

  This one breaks silently at runtime: there is no error and no warning, so a
  pinned-version bump in CI will not fail the build, it will just run a
  different command. Audit any job that shells through `sdk run` before
  upgrading.

  **What it fixes.** The arguments after `--` were spliced into the container's
  script with a bare `join(" ")`, so the shell inside re-parsed them. `avocado
  sdk run -- bash -lc 'U=/opt/x; ls $U'` arrived as `bash -lc U=/opt/x; ls $U`,
  which the shell read as two commands and whose `$U` the *outer* shell expanded
  to nothing — printing plausible output for a different directory rather than
  failing. Each element is quoted now, so argv is argv, matching `docker run`
  and `kubectl exec`.
- **`is_version_compatible` returns `Option<bool>` instead of `bool`.** Only
  affects consumers of the `avocado_cli` lib target. `None` means the remote
  version could not be read at all, which the old `bool` could not express -
  it collapsed "definitely older" and "unreadable" into the same `false`, and
  that collapse is what let an unparseable version fall through as a pass.

### Fixed
- **`avocado build` refuses a stale rootfs or initramfs install stamp.** An
  `overlay/` edit followed by `avocado build` alone used to build from the
  previous overlay content with exit 0 and an unchanged `AVOCADO_OS_BUILD_ID`,
  so the update pipeline never offered it. The build now validates the install
  stamps against the current inputs, the same check `install` already made.
- **The build id covers everything the image ships.** The tree hash no longer
  prunes `var/cache` and `var/log` wholesale (only `var/cache/dnf` is actually
  purged from the image), and the initramfs hash includes file ownership, which
  `cpio` preserves. A change under either previously reached the image without
  moving `AVOCADO_OS_BUILD_ID`, so devices running different bytes were never
  offered the update. Images re-id once.
- **`ext fetch --locked` fails on an extension the lock has no entry for**, and
  never writes the lock. It previously gated only edited pins and moved
  implied dependencies, letting a newly declared extension resolve against
  feed head and be recorded silently.
- **Signature files carry the whole signature.** `create_signature_content`
  assumed 64 bytes; an RSA signature was truncated to 64 bytes in `.sig` files
  by `sign_hash_manifest` and made `sign_file` panic. The length is now the
  algorithm's.
- **Editing an `overlay/` file now invalidates the install stamp.** The stamp
  hashed only the overlay's config value (dir name), so `avocado build` after
  an overlay edit shipped the previous file with no warning; the content
  digest now always folds in (verbatim and preprocessed overlays alike, and
  bare-string `overlay: mydir` declarations hash the right tree).
- **`ext build` resolves `$CC` from the cross-canadian bindir.** The
  target-sysroot gcc it found before is a target ELF that only fails on a
  cross-arch host, which same-arch CI never caught; the SDK env vars are now
  required up front and CI gained a qemuarm64 leg.
- **Extension packaging emits RPM-safe versions for pre-releases** and works
  against an rpm 4.20 SDK sysroot; `target-<name>:` overrides are honored on
  every ext path, recursively; extension versions resolve from the
  extension's own source tree.
- **Registry-name signing keys resolve in provision, sign, and `sdk run`;**
  deploy surfaces container script stderr instead of a generic failure;
  `connect auth` honors `--org` before the zero-orgs shortcut; PTY allocation
  derives from the environment; abandoned build volumes are reaped.
- **`source_date_epoch` is honored outside extension images.** The key was
  read only by `ext image`, which exports it inside its own script. The rootfs
  build script has always passed `-T "${SOURCE_DATE_EPOCH:-0}"` to
  `mkfs.erofs`, but nothing ever set the variable, so a project that
  configured an epoch got a reproducibility stamp on its `.raw` extensions and
  a silently ignored key everywhere else — including in `post_build` hooks,
  which run in their own container. Rootfs, initramfs and `post_build` runs
  now all carry it.

  Note the key still behaves two ways by design: absent config leaves the
  variable unset for rootfs/initramfs/`post_build`, because
  `SOURCE_DATE_EPOCH` changes the behavior of tools well beyond ours (gzip,
  tar, python bytecode) and hooks should not inherit that unasked. `ext image`
  continues to export `0`.
- **A runtime package's `compile:` section now counts as active.** Only
  `kernel.compile` and extension packages were scanned, so a section reached
  through `runtimes.<name>.packages.<pkg>.compile` was treated as unused: no
  target-dev sysroot was provisioned and the section's own `packages:` were
  dropped without a word. The build then failed much later on missing target
  headers or libraries, with nothing pointing back at the cause.

  That scan is also scoped to the current target now, the way the sibling
  extension scan already was. It previously read every runtime in the file
  regardless of `runtimes.<name>.target`, which in a multi-target config
  provisioned target-dev for runtimes the user had not asked to build. The scan
  reads the merged runtime config, so a `compile:` reference declared inside a
  `target-<t>:` override block counts too — selecting runtimes from resolved
  config while scanning unresolved config meant no target-dev sysroot was
  installed for such a section, yet `runtime build` still ran its compile
  script.
- **A runtime that names its `target:` only inside a `target-<t>:` block is no
  longer treated as targeting everything.** Override resolution strips the
  non-matching blocks before target selection reads the runtime, so such a
  runtime arrived with no `target:` key at all and matched the
  "no target declared, applies to every target" branch. `avocado sdk install
  --target qemux86-64` would install a raspberrypi4-only runtime's compile
  packages into the x86-64 target sysroot. A `target-<t>:` block for the target
  being built still keeps a runtime in scope even when it declares no `target:`
  of its own. This also scopes the extension and runtime steps of `avocado
  install`, which shared the selection logic through a duplicate that has been
  collapsed onto the fixed one.
- **Rootfs and initramfs no longer reinstall on every run.** `avocado sdk
  install` wiped and rebuilt both sysroots from scratch on every invocation,
  even with nothing changed. Removal detection compared the lockfile against
  *config-declared* packages only, so the per-kernel packages the install
  auto-appends (`packagegroup-avocado-{rootfs,initramfs}-modules-<kver>` and
  `kernel-image-<kver>`) read as "removed" from the second run onward and
  forced a clean reinstall. It now compares against the effective set —
  config packages plus those auto-appends.
  As a second-order effect of that false positive, the same path dropped those
  packages' version pins from the in-memory lockfile, so dnf resolved the
  kernel image and module packagegroup to newest-available instead of the
  locked NVR. `avocado.lock` looked pinned on disk but the pin never applied;
  it now binds.
- **Unchanged sysroots are skipped outright.** The rootfs and initramfs install
  stamps were written but never read, so each run still paid a kernel
  repoquery, a dnf transaction, and a lockfile rewrite. Both stamps are now
  read (batched into one container invocation) and a current stamp short-
  circuits the install. The stamp hash covers the effective package set,
  `sdk.repo_url`, `sdk.repo_release`, `sdk.disable_weak_dependencies`, and a
  digest of the sysroot's lockfile pins, so a snapshot bump, a feed switch, or
  an `avocado unlock` all invalidate it. `avocado {rootfs,initramfs} clean` now
  removes the install stamp along with the sysroot, and `--no-stamps` still
  forces a full reinstall.
- **`--connect-sign` guidance.** The deploy help text and the Level 2 setup
  messages now reference `avocado connect trust promote-root --key <KEY>` with
  its required `--key` option, matching the CLI reference documentation.

## [1.0.0-rc.1]

Release candidate for 1.0.0.

**Stability commitment.** Starting with 1.0.0, the `avocado.yaml` configuration
schema and the generated runtime manifest are a stable contract. Within the
1.x series, changes to both are **additive only** — new optional keys and new
manifest fields may be introduced, but existing keys, their meaning, and the
shape of a produced manifest will not change in a backwards-incompatible way.
Breaking changes are reserved for the next major version. This release candidate
exists to exercise that contract in the field before it is frozen at 1.0.0.

The breaking cleanups that land the 1.0 baseline (see **Changed**/**Removed**)
are made now, in the RC, precisely so 1.0.0 can commit to the contract above.

### Added
- **Connect-signed TUF deploy.** A new `--connect-sign` flag on the deploy
  commands routes TUF metadata signing through Avocado Connect (`sign-for-deploy`
  API client + types, Connect-signed metadata path, `runtime_uuid` sent in the
  sign request). The prerequisite signing-key requirement is surfaced up front.
- **Per-target section overrides.** `rootfs`, `initramfs`, and `kernel` sections
  now honor `target-<name>:` override blocks, resolved on the composed config so
  path-based image sources are preserved.
- **Opt-in overlay preprocessing.** Overlay files can now be preprocessed at
  build time (opt-in).
- **`config show` signing state.** Per-runtime `signing_enabled` is now exposed
  in `avocado config show`.
- **VM software TPM.** VMs now provide a software TPM so tpm2-enabled images boot
  without stalling.

### Changed
- **Lockfile relocated to top-level `avocado.lock`.** The resolved lockfile now
  lives at the project root. Update any tooling or ignore rules that referenced
  the previous location.
- **Extension `type: path` mounts derived from config.** Path mounts are now
  computed directly from `avocado.yaml`; the separate `ext-paths.json` sidecar is
  gone (see **Removed**).
- **Release candidates ship as latest.** `-rc` tags now publish as full
  (non-prerelease) GitHub releases, so the CLI update check, `avocado upgrade`,
  and the Homebrew tap present release candidates to users as the latest version.
  `-alpha`/`-beta` tags remain internal-only prereleases. (#170)
- **VM guest networking.** VMs use `virtio-net-pci` so the guest NIC binds on the
  q35 machine type.
- **Abandoned build volumes reclaimed automatically.** `install` and `build` now
  delete provably-abandoned per-project `avo-*` Docker volumes (source directory
  gone, or `.avocado-state` missing or pointing at a different volume) when a new
  volume is created, so they no longer accumulate after a project directory is
  removed without `avocado clean`. A stale or half-populated volume now fails the
  rootfs build with an actionable message pointing at `avocado clean`/`avocado
  prune` instead of a cryptic `grep: .../etc/passwd` error. (#178)

### Fixed
- **Standalone `avocado kernel image` on non-arm targets.** The command located
  the kernel by its arm64 `Image` name under `rootfs/boot/`, so it failed on
  x86-64 (where the kernel is `bzImage`). It now resolves the arch-normalized
  symlink `rootfs install` stages at `$AVOCADO_PREFIX/kernel/<kver>/Image` — the
  same path `runtime build` reads — so it works across architectures. (#171)
- **Deploy repo server startup race.** Fixed a race in the deploy repo server
  startup.
- **`cli_requirement` gating on pre-release builds.** A project's
  `cli_requirement` is now matched against the running version with any
  pre-release/build metadata stripped, so pre-release CLI builds (e.g. this
  release candidate) satisfy ordinary requirements like `>=0.25` or `^1` instead
  of being spuriously rejected by semver's pre-release matching rule.

### Removed
- **`ext-paths.json`.** Extension path mounts are now derived from config; the
  sidecar file is no longer written or read.

[1.3.0]: https://github.com/avocado-linux/avocado-cli/releases/tag/1.3.0
[1.3.0-rc.1]: https://github.com/avocado-linux/avocado-cli/releases/tag/1.3.0-rc.1
[1.2.0]: https://github.com/avocado-linux/avocado-cli/releases/tag/1.2.0
[1.1.0]: https://github.com/avocado-linux/avocado-cli/releases/tag/1.1.0
[1.0.0]: https://github.com/avocado-linux/avocado-cli/releases/tag/1.0.0
[1.0.0-rc.5]: https://github.com/avocado-linux/avocado-cli/releases/tag/1.0.0-rc.5
[1.0.0-rc.4]: https://github.com/avocado-linux/avocado-cli/releases/tag/1.0.0-rc.4
[1.0.0-rc.3]: https://github.com/avocado-linux/avocado-cli/releases/tag/1.0.0-rc.3
[1.0.0-rc.2]: https://github.com/avocado-linux/avocado-cli/releases/tag/1.0.0-rc.2
[1.0.0-rc.1]: https://github.com/avocado-linux/avocado-cli/releases/tag/1.0.0-rc.1
