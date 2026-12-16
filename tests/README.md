# Test layout guide

How the avocado-cli tests are organized and how to add one. Contribution rules live in [CONTRIBUTING.md](../CONTRIBUTING.md); the PKCS#11/TPM tests have their own section at the end.

## Running tests

Run everything inside the sandbox. It gives the command stub `docker`/`sudo`/`ssh`/`scp`, a throwaway HOME, and a network namespace with loopback only, so a test cannot reach the host engine or the internet:

```bash
scripts/test-sandbox.sh cargo test --locked                    # everything
scripts/test-sandbox.sh cargo test --locked --test cli_rootfs  # one target
scripts/check.sh                                               # fmt, clippy, tests, coverage
```

The sandbox exits 1 if a passing command called the stub docker (`SANDBOX_ALLOW_STUB_CALLS=1` allows it) and 2 when it cannot run at all. Tests are offline: loopback servers only, no real network, no real docker.

Swtpm-backed tests (`pkcs11_integration_test`, `pkcs11_rubicon`) fail when swtpm is missing. Set `AVOCADO_ALLOW_NO_SWTPM=1` to skip them on your machine. CI must not set it, so a missing TPM prerequisite fails the job instead of silently dropping that coverage.

## Coverage

`scripts/coverage-production.sh` runs `cargo llvm-cov` through the sandbox, drops lines inside `#[cfg(test)]` regions, and compares production line coverage with the committed floor in `coverage-floor.txt`. Files that cannot be covered are listed with a reason in `coverage-exclusions.txt` (each needs a `// coverage-excluded:` marker in the source).

## Targets

Every `tests/*.rs` file is its own test target. `test_files_reachable` fails if a `.rs` file under `tests/` is not compiled by any target.

| Area | Targets |
|------|---------|
| Binary-level CLI suites (the built `avocado` against the fake engine) | `cli_seam`, `cli_dispatch`, `cli_flag_contracts`, `cli_build_install`, `cli_sdk_install`, `cli_sdk_tools`, `cli_ext_build`, `cli_ext_fetch`, `cli_ext_image_package`, `cli_ext_install`, `cli_ext_misc`, `cli_fetch_save_update`, `cli_init_kernel_initramfs`, `cli_rootfs`, `cli_runtime_build`, `cli_runtime_install`, `cli_runtime_provision_deploy`, `cli_project_admin`, `cli_sign`, `cli_signing_keys` |
| Connect commands against the fake Connect API | `cli_connect_auth`, `cli_connect_client`, `cli_connect_fleet`, `cli_connect_project`, `cli_connect_upload` |
| Remote, VM and hub (fake `ssh`, fake hub) | `cli_remote`, `cli_runs_on`, `cli_vm`, `vm_logic`, `vm_runtime`, `runs_on_integration`, `runs_on_cleanup`, `hitl_server`, `rubicon_json` |
| Container dev mode (real loopback listeners, fake `ssh`/`docker`) | `container_dev_cli`, `container_dev_e2e`, `container_dev_security`, `container_dev_arch` |
| Engine client | `engine_api` (the built-in docker client against a fake Engine API), `fake_engine` (self-tests of the fake docker) |
| Wiring guards (a feature reaches the container or every command that needs it) | `feed_preflight_wiring`, `kernel_cmdline_wiring`, `source_date_epoch_wiring`, `signing_key_mounts`, `config_form_consumers`, `provisioning_stays_in_provision`, `no_hand_rolled_stdio_flags`, `generated_scripts`, `argv_boundaries`, `test_files_reachable` |
| Behavior suites | `feed_preflight_behavior`, `phase_failures`, `stamp_inputs`, `overlay_reconcile`, `ext_install_runtime`, `ext_package_files`, `ext_runtime_selection`, `ext_version_source`, `provision_bundle`, `signing_sbom`, `signing_keys_create`, `signing_integration`, `disk_writer_cancel`, `load_archive_safety`, `upgrade_integrity`, `version` |
| Config and schema | `config_introspection`, `config_paths`, `interpolation`, `schema_rules`, `target_precedence`, `integration` |
| PKCS#11 and TPM | `pkcs11_integration_test`, `pkcs11_rubicon` |
| Residual sweep (production code the per-command targets leave uncovered) | `residual_coverage`, `utils_small` |

`tests/commands/` and `tests/workflows/` are older module trees compiled through `tests/integration.rs`.

## Unit tests in src

`#[cfg(test)]` modules inside `src/` stay for pure logic that needs private items: parsers, formatting, path and string helpers. Anything that runs a command, touches the engine or spawns the binary belongs in a `tests/` target, where it uses only the public surface and the fakes below.

## Shared helpers

- `tests/common/mod.rs`: runs the built CLI from a tempdir (`run_cli`, `run_cli_in_dir`, `run_cli_in_temp*`, `assert_cmd`, `refute_cmd`) and returns a `TestResult` with exit status, stdout and stderr.
- `tests/common/fake_engine.rs`: `FakeEngine`. `FakeEngine::new()` makes a private state dir, home and tmp. `rule(prefix, exit, stdout, stderr)` queues a canned answer. `command(program, args)` builds a `Command` with the fake docker first on PATH and `AVOCADO_DOCKER_CLI=1`. `calls()` returns every recorded `Call` (`argv`, `stdin`, `stdin_text()`) in order.
- `tests/support/fake-docker` (`tests/support/docker` is a symlink): records each call under `$FAKE_DOCKER_DIR/calls/NNNN/{argv,stdin}`. An optional `$FAKE_DOCKER_DIR/rules` file holds TAB-separated lines `PREFIX EXIT STDOUT_FILE [STDERR_FILE [NEEDLE]]`. The first rule whose PREFIX matches the leading arguments (and whose NEEDLE, if set, appears in the arguments or stdin) wins; no match exits 0. Use `-` for an unused field before a NEEDLE.
- `tests/support/fake-ssh` (`tests/support/ssh` is a symlink): same recording under `$FAKE_SSH_DIR/calls/`, stdin only with `FAKE_SSH_RECORD_STDIN=1`. The `$FAKE_SSH_DIR/script` file holds `SELECTOR EXIT [STDOUT_FILE [STDERR_FILE]]` lines, where SELECTOR is a call number (`3` or `0003`) or `@NEEDLE` to match any call whose arguments or stdin contain NEEDLE. Prefer `@NEEDLE` where call numbers are unstable.
- `tests/support/fake_connect.rs`: an axum fake of the Connect API on loopback. `FakeConnect::start()`, `base_url()`, `url(path)`, `on(method, path, Reply)`, `requests()`, `requests_to(method, path)`, `only_request(method, path)`. `Reply::json/raw/empty` with `.header()` and `.delay()`; `Recorded` exposes `header()`, `body_text()`, `json()`. `write_credentials()` and `closed_url()` set up a saved login and a refused connection.
- `tests/fixtures/`: `configs/` (sample `avocado.yaml` files), `coverage/` (inputs for the coverage script's tests), `test-signing-container.sh`.

## Writing a test

- Name the scenario and the outcome (`ext_install_refuses_unknown_runtime`), not the function under test.
- Assert exact values: the exit code, the full message, the container script text or argv, the files left on disk. "No error" and "is non-empty" are not assertions.
- Name the mutation that must fail the test before you write it, and flip it once to check.
- A bug you find and cannot fix in the same change becomes `#[ignore = "bug: <what is wrong and where>"]`, with the assertion written for the correct behavior.
- Session container calls are `exec`, not `run`: a `run` prefix rule will not match them.
- Read recorded calls through a retry wrapper (see `calls_of` in `tests/cli_build_install.rs`): `FakeEngine::calls()` can read a call directory while it is half written and panic.
- A test that changes process env (`HOME`, `XDG_*`, `AVOCADO_*`) must serialize behind a `static Mutex` (see `ENV_LOCK` in `tests/cli_connect_client.rs`), because tests in one target share a process. Prefer `Command::env` on the spawned binary.
- Offline only: loopback servers, the fakes above, no real network.

## Integration Tests for PKCS#11/TPM Support

### Running Tests Locally

#### Automated Tests (Software TPM)

The integration tests automatically start a software TPM simulator (swtpm) for testing:

```bash
# Install prerequisites
sudo apt install swtpm swtpm-tools libtpm2-pkcs11-1 tpm2-tools

# Run the tests (inside the sandbox, see the layout guide above)
scripts/test-sandbox.sh cargo test --locked --test pkcs11_integration_test
```

#### What the Tests Do

1. **Automatically start swtpm** - A software TPM simulator in the background
2. **Initialize the TPM** - Set up the simulated TPM device
3. **Test key generation** - Generate ECC P-256 keys in the TPM
4. **Test signing** - Sign data using TPM-backed keys
5. **Test end-to-end workflow** - Complete key lifecycle
6. **Test key registration and removal** - Register TPM keys with avocado and remove them by name or key ID
7. **Cleanup** - Automatically stop swtpm and remove temporary files

#### Test Output

```
running 11 tests
test test_auth_method_parsing ... ok
test test_device_type_parsing ... ok
test test_keyid_generation ... ok
test test_pkcs11_uri_building ... ok
test test_pkcs11_uri_parsing ... ok
test test_tpm_connection ... ok
test test_tpm_key_generation ... ok
test test_tpm_signing ... ok
test test_end_to_end_tpm_workflow ... ok
test test_tpm_key_registration_and_removal ... ok
```

If swtpm or libtpm2-pkcs11 is missing, the swtpm-backed tests fail loudly. Set `AVOCADO_ALLOW_NO_SWTPM=1` to skip them locally (they print `SKIPPED`). Never set it in CI: `CI=true` ignores it, and a skip there would let the TPM coverage rot unnoticed.

### CI/CD Integration

#### GitHub Actions Example

```yaml
- name: Install TPM Testing Tools
  run: |
    sudo apt-get update
    sudo apt-get install -y swtpm swtpm-tools libtpm2-pkcs11-1 tpm2-tools

- name: Run PKCS#11 Integration Tests
  run: cargo test --test pkcs11_integration_test
```

#### GitLab CI Example

```yaml
test:pkcs11:
  stage: test
  before_script:
    - apt-get update
    - apt-get install -y swtpm swtpm-tools libtpm2-pkcs11-1 tpm2-tools
  script:
    - cargo test --test pkcs11_integration_test
```

### Testing with Real Hardware

To test with actual TPM or YubiKey hardware:

#### Physical TPM

```bash
# Install TPM packages
sudo apt install libtpm2-pkcs11-1 tpm2-tools

# Add your user to the TPM group
sudo usermod -a -G tss $USER

# Log out and back in, then test
avocado signing-keys create my-tpm-key --pkcs11-device tpm --generate --auth none
```

#### YubiKey

```bash
# Install YubiKey packages
sudo apt install yubikey-manager libykcs11-1

# Insert YubiKey, then test
avocado signing-keys create my-yk-key --pkcs11-device yubikey --generate --auth prompt
```

### Troubleshooting

#### swtpm not found

```bash
sudo apt install swtpm swtpm-tools
```

#### TPM PKCS#11 library not found

```bash
sudo apt install libtpm2-pkcs11-1
```

#### Tests are skipped

If tests are skipped (`AVOCADO_ALLOW_NO_SWTPM=1`) or fail on a missing prerequisite, check that both swtpm and libtpm2-pkcs11-1 are installed:

```bash
which swtpm
dpkg -l | grep libtpm2-pkcs11
```

#### Permission denied errors

When testing with real TPM hardware, ensure your user is in the `tss` group:

```bash
sudo usermod -a -G tss $USER
newgrp tss
```

