# Contributing

Thanks for helping improve the Avocado CLI.

## Questions, bugs, and ideas

- **Questions:** ask in the [Avocado Discord](https://www.peridio.com/join-our-discord).
- **Bugs and feature requests:** open an [issue](https://github.com/avocado-linux/avocado-cli/issues). For a bug, include the CLI version (`avocado --version`), your host OS, and the command that failed.
- **Security vulnerabilities:** do **not** open a public issue. See [SECURITY.md](./SECURITY.md).

## Code of conduct

This project follows the [Avocado Code of Conduct](https://docs.peridio.com/policies/coc). By taking part, you agree to follow it.

## Building and testing

Use stable Rust with `rustfmt` and `clippy`, and install `cmake`. CI runs the test suite on stable and checks all targets with Rust 1.100.0, the minimum declared in `Cargo.toml`. CI rejects repository-level `rust-toolchain` files.

For SDK builds, check the version of `nativesdk-rust` in the selected channel. The 2024 and 2026 `next` feeds provide Rust 1.100.1. Extension CI uses `next`, while new projects default to `edge`. Building this CLI from source on `edge` requires Rust 1.100 or newer in the corresponding SDK feed.

```bash
cargo build
```

### The local gate

Run this before you open a pull request:

```bash
scripts/check.sh
```

It runs four checks in order and prints one line for each:

| Check | Command |
|-------|---------|
| `fmt` | `cargo fmt --all -- --check` |
| `clippy` | `cargo clippy --locked --all-targets --all-features -- -D warnings` (through `scripts/test-sandbox.sh`) |
| `test` | `cargo test --locked` (through `scripts/test-sandbox.sh`) |
| `coverage` | `scripts/coverage-production.sh` |

Each line is `PASS`, `FAIL` or `NOT RUN`, followed by `checks: N/M run`, where N counts only the checks that executed. Exit status: 0 when every check ran and passed, 1 when a check that ran failed, 2 when nothing failed but a check could not run. A check is `NOT RUN` when its tool is missing, it exits 2 (for example no sandbox namespace), or you list it in `CHECK_SKIP=name[,name]`. A run with exit 2 is not a pass: do not report it as one.

The coverage check needs `cargo-llvm-cov`. CI also runs `cargo deny check advisories bans licenses sources` and `cargo audit` (policy in `deny.toml` and `.cargo/audit.toml`; each exception carries a reason and a review date), plus a Windows compile check, `cargo doc`, shell and workflow lint and a TLS guard on pull requests (see `.github/workflows/pr.yml`):

```bash
cargo install cargo-audit --locked
cargo audit

# needs the MSVC toolchain, NASM, and cmake
cargo check --target x86_64-pc-windows-msvc --all-targets
```

### Offline tests and the sandbox

Tests never use the network, the host container daemon, or your real `HOME`. `scripts/test-sandbox.sh CMD [ARGS...]` runs a command in a network namespace that holds only loopback, with a temporary `HOME`, `XDG_*` and `TMPDIR`, a `DOCKER_HOST` that points at a missing socket, and stub `docker`, `sudo`, `ssh` and `scp` first on `PATH`. It forwards `CARGO_*`, `RUSTUP_HOME`, `LLVM_*`, `CI`, `SANDBOX_*`, `AVOCADO_ALLOW_NO_SWTPM` and `AVOCADO_GENERATED_SCRIPTS_DIR`. A command that passes but called the stub `docker` fails with exit 1 (set `SANDBOX_ALLOW_STUB_CALLS=1` to allow it). Exit 2 means no namespace could be set up; the script needs `systemd-run --user`, or `sudo -n` with `unshare`, `setpriv` and `ip`, plus `python3`. CI runs `scripts/test-sandbox.sh cargo test --locked --no-fail-fast --offline` after a networked `cargo fetch --locked` and `cargo build --locked --all-targets`, so fetch and build first if you run it by hand.

Tests that need the container engine or `ssh` use the recording fakes in `tests/support/` (`fake-docker`, `fake-ssh`). `tests/common/fake_engine.rs` starts a program against the fake `docker` by setting `AVOCADO_DOCKER_CLI=1`; the headers of `tests/support/fake-docker` and `tests/support/fake-ssh` document the recorded-call layout and the tab-separated rule files. Add rules there instead of reaching for a real daemon.

### PKCS#11 and TPM prerequisites

The full suite needs `swtpm`, `tpm2-tools` and `libtpm2-pkcs11` (CI installs `cmake swtpm tpm2-tools libtpm2-pkcs11-1`). Without them the PKCS#11 tests fail. On a machine where you cannot install them, `AVOCADO_ALLOW_NO_SWTPM=1` makes those tests skip with a loud message. Never set it in CI: with `CI=true` the tests never skip.

### Coverage

`scripts/coverage-production.sh` measures production lines only: lines inside `#[cfg(test)]`-gated items are dropped from the count. It fails when production coverage is below `coverage-floor.txt`.

- **Floor ratchet.** `coverage-floor.txt` holds one percentage. It only goes up: `scripts/coverage-production.sh --write-floor` writes a floor 0.1 points below the measured value, as margin for one-line run-to-run variation, and never lowers it, and CI fails a pull request that lowers the value against its base.
- **Exclusions.** `coverage-exclusions.txt` lists files left out of the figure, one `<path-glob> | <reason>` per line. An entry counts only when the matching file also carries a `// coverage-excluded: <reason>` marker line before its first `#[cfg(test)]`. A marker without an entry, or an entry without a marker, fails the check, and excluded lines may not exceed 3% of production lines. The file has no entries today; each addition is reviewed in its pull request.
- **Other modes.** `--files GLOB[,GLOB]` (with `--min PCT`, default 85) checks only the matching files, `--check-exclusions` checks the exclusions and cap without the floor, `--lcov FILE` reuses an export, and `--self-test` runs the script's own checks.

### Flaky tests

A test that fails once and passes on a rerun is a bug, not noise. Retry it once. If it fails a second time, investigate; do not keep rerunning. Quarantine is allowed only with a named owner and an issue, and an `#[ignore = "bug: <reason>"]` needs that reason. Never skip, delete or loosen a previously stable test to get a green run.

### Test layout

Unit tests live in a `#[cfg(test)]` module next to the code. Integration tests live in `tests/`, one file per area (`cli_*.rs` drive the binary, the rest exercise library behavior), with shared helpers in `tests/common/` and fakes in `tests/support/`. See `tests/README.md` for how the tests are organized.

## Pull requests

- Open pull requests against `main`. Keep each change focused, and describe what you changed and why.
- Add unit tests for each new feature or behavior change. For a bug fix, add a test that fails without the fix. Put unit tests in a `#[cfg(test)]` module next to the code, and integration tests in `tests/`.
- Make sure the checks above pass.

## Licensing of contributions

This project is provided under the [Apache License 2.0](https://github.com/avocado-linux/avocado-cli/blob/main/LICENSE).

By submitting a contribution (a pull request, patch, code, documentation, or any other material) for inclusion in this project, you agree that:

- **License.** Your contribution is licensed under the Apache License 2.0, the same terms as the rest of the project, as described in Section 5 of the license.
- **Right to contribute.** Your contribution is your original work, or you otherwise have the right to submit it, and submitting it does not violate any third party's rights or any agreement or law that applies to you.
- **No third-party personal data.** Your contribution does not contain personal information about any third party.
- **Nothing unlawful.** Your contribution is not defamatory, misleading, infringing, or otherwise unlawful.

Please do not submit anything you do not have the right to license this way.
