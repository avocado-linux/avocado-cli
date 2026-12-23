# Provisionable bundles and their dependencies

`avocado provision --pack` (and `--rubicon`, which packs) captures what the
SDK's provision hook needs as a content-addressed bundle; `avocado provision
--bundle` replays it on another machine, usually a site hub. The hub has no
build tree, none of the build site's paths, and none of its credentials. A
bundle is only useful if everything it needs is either inside it or
reachable from the hub.

## What a bundle carries

| Input | How the hub gets it |
| --- | --- |
| Runtime images, BSP bootfiles, stone manifest and scripts | In the bundle (blobs) |
| The project config and lock | In the bundle (`bundle.json`) |
| Rubicon run profiles | In the bundle, resolved at pack time |
| Path-sourced extensions (`source: { type: path }`) | In the bundle: one tar.gz each; the bundled config points at the copy |
| Package-sourced extensions | Fetched by the hub from the package feed, pinned by the lock. With `--carry-sdk`: in the bundle, like a path source |
| The SDK | Installed by the hub from the package feed, pinned by the lock. With `--carry-sdk`: installed from the packages in the bundle |
| Git-sourced extensions | Fetched by the hub from the repository. With `--carry-sdk`: in the bundle, like a path source |
| The SDK container image and the CLI | Downloaded by the hub, never in the bundle |

## Path sources

At pack time each path-sourced extension's directory is archived
(deterministic: sorted, owner 0, mtime 0; `.git` and `.avocado*` left out)
and stored as a blob. The bundled `avocado.yaml` points the source at
`.avocado-bundle/ext/<name>`, where the hub unpacks it before `sdk install`,
so the install, the config merge and the extension's own SDK contributions
all resolve locally.

Before this, a hub fetched the path as written, relative to its own work
directory. It existed only by accident (a work directory left over from an
earlier run), and a fresh target failed in `sdk install`.

## Private git, private feeds: the rule

**Anything the hub cannot fetch anonymously is carried.**

Without `--carry-sdk`, the hub fetches the SDK, the package-sourced
extensions and the git-sourced extensions itself. That works when the feed is
public and the repository is public.

With `--carry-sdk`, the bundle holds all three:

- **Private git extensions:** the pack archives the source that `avocado
  install` already fetched into the SDK volume, in the same way as a path
  source. The hub clones nothing.
- **Private or unreachable package feeds:** the bundle holds the SDK's packages
  and the source of each extension that came from a feed. The hub asks no feed
  for anything, and it needs no feed credential.

## Carrying the SDK

Use `--carry-sdk` when the hub cannot reach the package feed: the feed runs on
the packing machine, or it is private. A project on a public feed does not need
it. The flag is off by default. It works with `--pack` and with `--rubicon`, and
not with `--runs-on`, because the SDK is then not on the packing machine:

```sh
avocado provision <runtime> --pack <dir> --carry-sdk
avocado provision <runtime> --rubicon <board> --carry-sdk
```

### What the bundle holds

- Every package that is installed in the packing machine's SDK, and no other.
  The pack compares the header digest of each file with the installed package.
- The source of each extension that the target's runtimes use, also when it came
  from a feed or from git, or only as a dependency of another extension.
- A configuration that names no feed. The pack removes the feed definitions and
  addresses, and also `connect.org`, because it often names the organization of
  a private feed. The pack stops and names the setting in these cases:
  - A feed address, user name or password is also in another setting.
  - A feed setting takes its value from a setting that stays, such as
    `{{ config.mirror }}`. A value that comes only from the environment, and the
    release and channel of `distro`, can stay.
  - Another setting refers to a removed one, also in the `avocado.yaml` of an
    extension in the bundle.

The pack does not look for feed addresses or passwords in the `avocado.yaml` of
an extension. They travel with the bundle. The lock file also travels unchanged,
and it can name feed addresses.

The replay installs the SDK from these packages alone. It does not install the
root filesystem, the initramfs or the target sysroot, which provisioning does
not read.

### What you need

- **`createrepo_c` on the packing machine**, as for `avocado feed index`. The
  pack stops at the start when it is missing. The hub does not need it.
- **An SDK for the hub's CPU architecture.** The packages are for one
  architecture. To pack for another one, pass `--sdk-arch` (`x86-64` or
  `aarch64`) to `avocado install` and to `avocado provision`. A replay refuses a
  bundle for another architecture before it downloads anything.
- **A release with this flag on both sides.** The hub runs the CLI release that
  packed the bundle. An older CLI refuses the bundle by its format number.
- **Internet access at the hub.** The hub still downloads the SDK container
  image and the CLI. The flag replaces the package feed and the git
  repositories, not the network.

### What it costs

Measured on two Jetson projects:

| Upload | Size |
| --- | --- |
| First one | 340 MiB and 417 MiB |
| After an SDK change | An archive of 42 to 50 MiB, and each changed package of 1 MiB or more |
| Same SDK again | Nothing |

The packages also stay on the packing machine, in `.avocado/bundle-packages/`,
with one directory for each runtime and target. The next pack of the same SDK
then downloads nothing. You can delete `.avocado/bundle-packages/` at any time.

### Uploads stay in Connect

No command or API deletes an uploaded bundle or its blobs. They stay unless
someone with access to Connect's storage removes them. Do not carry packages
that you must delete by a certain date, for example under a license.

Every member of the organization can read a bundle that belongs to no project.
Packages from a restricted feed are then readable by all of them.

### When the feed has changed

When the packages are not here from an earlier pack, the pack downloads exactly
the installed versions from the project's feeds. If a feed changed since the
install, the pack can stop, and it names the packages:

| The feed | What to do |
| --- | --- |
| No longer has an installed version | `avocado update`, then `avocado install`, build again, and pack again |
| Has other content for the same version, for example because it was rebuilt in place | `avocado sdk clean`, then `avocado install`, and pack again |

### Replaying in a directory you also use by hand

A replay records which package set it installed. When the next carried bundle
has another set, the replay cleans the SDK first. A bundle without packages also
cleans an SDK that a carried set left, and then installs from the feed. Where no
carried set was installed, it keeps the SDK. Only replays keep this record.
If you run `avocado install` or another command that changes the SDK in a replay
directory, run `avocado sdk clean` there before the next replay.

## Status

| Case | Today |
| --- | --- |
| Path source | Carried (bundle field `ext_sources`) |
| Stone include path in the project | Carried (bundle field `src_includes`) |
| Public git source | Fetched by the hub; carried with `--carry-sdk` |
| Private git source | Carried with `--carry-sdk` |
| Public package feed | Fetched by the hub; carried with `--carry-sdk` |
| Private package feed, or one the hub cannot reach | Carried with `--carry-sdk` (bundle field `sdk_packages`) |
| No network at the site | Not supported: the hub downloads the SDK image and the CLI |
