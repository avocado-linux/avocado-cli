//! `avocado profiles list` — discover provisioning profiles available
//! for a target by reading the stone manifest from the installed SDK
//! volume.
//!
//! Profiles aren't statically declared anywhere the desktop app can
//! parse — they're populated into the SDK container's
//! `$AVOCADO_SDK_PREFIX/stone/stone-<target>.json` file during
//! `avocado install`. This command shells out to a one-shot
//! `docker run --rm` against the SDK volume to cat that file and
//! return the parsed profiles in a stable JSON shape.
//!
//! Inspector-style long-running containers (per-project) would let us
//! amortize the docker startup; we'll layer that on later once the UI
//! has more uses for it.

use anyhow::{Context, Result};
use serde::Deserialize;
use serde_json::{json, Value as JsonValue};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use crate::utils::config::Config;
use crate::utils::output::{print_info, OutputLevel};
use crate::utils::output_format::{emit_json_object, OutputFormat};
use crate::utils::target::resolve_target as resolve_config_target;
use crate::utils::volume::VolumeState;

pub struct ProfilesListCommand {
    pub config_path: String,
    pub target: Option<String>,
    pub output: OutputFormat,
}

/// What to tell the user when the SDK volume holds no manifest for `target`.
///
/// Names the target: the reason a manifest is missing is as often "this is not
/// the target you installed" as it is an incomplete install, and the human
/// output prints only this string -- the structured `target` field that
/// [`ProfilesListCommand::bail_unavailable`] emits is JSON-only.
fn manifest_missing_reason(target: &str) -> String {
    format!(
        "No stone manifest for target '{target}' in the SDK volume. Either `avocado install` \
         has not completed for '{target}', or '{target}' is not the target you meant -- it comes \
         from --target, else AVOCADO_TARGET, else `default_target` in avocado.yaml."
    )
}

impl ProfilesListCommand {
    pub async fn execute(&self) -> Result<()> {
        let composed = Config::load_composed(&self.config_path, self.target.as_deref())
            .with_context(|| format!("Failed to load config at {}", self.config_path))?;
        let config = &composed.config;

        // `resolve_target`, not a local flag-then-`default_target` chain: that
        // chain skipped AVOCADO_TARGET, which every other command honors --
        // including the interpolation that produced `composed` just above, so
        // this function looked up one target while holding a config resolved
        // for another. With the env var set and a different `default_target`
        // in avocado.yaml, the manifest read went to a target the user never
        // asked for and reported its SDK install as incomplete.
        let target = match self.resolve_target(config) {
            Some(t) => t,
            None => {
                return self.bail_unavailable(
                    None,
                    "No target specified. Use --target, set AVOCADO_TARGET, or set \
                     `default_target` in avocado.yaml.",
                );
            }
        };

        // SDK image is templated in the config; the composed config has
        // already done {{ avocado.* }} interpolation against our target.
        let Some(sdk_image) = config.get_sdk_image() else {
            return self.bail_unavailable(Some(&target), "avocado.yaml has no `sdk.image` set.");
        };

        // Volume lookup: .avocado-state lives next to avocado.yaml; if
        // it's missing the project hasn't been installed yet, so there's
        // no SDK volume to inspect.
        let project_dir = Path::new(&self.config_path)
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| Path::new(".").to_path_buf());
        let volume = match VolumeState::load_from_dir(&project_dir)? {
            Some(v) => v,
            None => {
                return self.bail_unavailable(
                    Some(&target),
                    "SDK not yet installed for this project. Run `avocado install` first.",
                );
            }
        };

        if let Err(e) =
            crate::utils::stacks::mount_views_for_read(&volume.container_tool, &volume, &target)
                .await
        {
            return self.bail_unavailable(Some(&target), &format!("{e:#}"));
        }

        // Read the stone manifest. The path uses `uname -m` inside the
        // SDK container so the architecture-specific subdir resolves
        // automatically (x86_64 vs aarch64). Glob covers both layouts.
        let raw = match Self::read_stone_manifest(
            &volume.container_tool,
            &volume.volume_name,
            sdk_image,
            &target,
        )
        .await
        {
            Ok(Some(s)) => s,
            Ok(None) => {
                return self.bail_unavailable(Some(&target), &manifest_missing_reason(&target));
            }
            Err(e) => {
                return self.bail_unavailable(
                    Some(&target),
                    &format!("Could not read stone manifest from the SDK volume: {e:#}"),
                );
            }
        };

        let manifest: StoneManifest =
            serde_json::from_str(&raw).with_context(|| "Failed to parse stone manifest JSON")?;

        // Stable ordering: profile keys sorted alphabetically, with the
        // declared default (if any) bubbled to the top so the desktop
        // app's picker selects the right item by default without extra
        // logic.
        let mut profiles: Vec<_> = manifest
            .provision
            .as_ref()
            .map(|p| p.profiles.iter().collect::<Vec<_>>())
            .unwrap_or_default();
        let default = manifest
            .runtime
            .as_ref()
            .and_then(|r| r.provision_default.clone());
        profiles.sort_by(|a, b| a.0.cmp(b.0));
        if let Some(ref d) = default {
            if let Some(pos) = profiles.iter().position(|(name, _)| *name == d) {
                let entry = profiles.remove(pos);
                profiles.insert(0, entry);
            }
        }

        // The provision section is the source of truth for both env
        // blocks and field metadata. Both output modes resolve each
        // profile's enabled fields by walking the env blocks it
        // references and pulling the matching entries from
        // `provision.fields`.
        let provision = manifest.provision.as_ref();

        let rubicon = rubicon_refs(config, &self.config_path, self.target.as_deref());

        if self.output.is_json() {
            emit_json_object(&json!({
                "available": true,
                "target": target,
                "default": default,
                "rubicon": rubicon,
                "profiles": profiles.iter().map(|(name, p)| {
                    let fields = provision
                        .map(|prov| resolve_profile_fields(prov, p))
                        .unwrap_or_default();
                    json!({
                        "name": name,
                        "script": p.script,
                        "fields": fields,
                    })
                }).collect::<Vec<_>>(),
            }));
        } else {
            println!("Target: {target}");
            if let Some(ref d) = default {
                println!("Default profile: {d}");
            }
            if profiles.is_empty() {
                println!("No provisioning profiles declared in stone manifest.");
            } else {
                println!("Available profiles:");
                for (name, p) in &profiles {
                    let script = p.script.as_deref().unwrap_or("(no script)");
                    println!("  {name} → {script}");
                    let fields = provision
                        .map(|prov| resolve_profile_fields(prov, p))
                        .unwrap_or_default();
                    for field in &fields {
                        let var = field["name"].as_str().unwrap_or("?");
                        let field_type = field["type"].as_str().unwrap_or("string");
                        let required = if field["required"].as_bool().unwrap_or(false) {
                            "required"
                        } else {
                            "optional"
                        };
                        let label = field["label"].as_str().filter(|s| !s.is_empty());
                        let description = field["description"].as_str().filter(|s| !s.is_empty());
                        match (label, description) {
                            (Some(l), Some(d)) => {
                                println!("      {var} ({field_type}, {required}): {l}");
                                println!("        {d}");
                            }
                            (Some(l), None) => {
                                println!("      {var} ({field_type}, {required}): {l}");
                            }
                            (None, Some(d)) => {
                                println!("      {var} ({field_type}, {required}): {d}");
                            }
                            (None, None) => {
                                println!("      {var} ({field_type}, {required})");
                            }
                        }
                        println!("        supply with: --env {var}=<value>");
                    }
                }
            }
        }
        if let Some(refs) = rubicon.as_object().filter(|r| !r.is_empty()) {
            println!("Rubicon run profiles (provision --rubicon):");
            for (profile, r) in refs {
                let side = |w: &str| {
                    r[w]["name"]
                        .as_str()
                        .map(|n| format!("{w} {n} ({})", r[w]["from"].as_str().unwrap_or("?")))
                };
                let parts: Vec<String> = ["before", "after"].into_iter().filter_map(side).collect();
                println!("  {profile}: {}", parts.join(", "));
            }
        }

        Ok(())
    }

    /// Emit the "unavailable" envelope in JSON mode, or print a
    /// helpful prose message in human mode. Always exits Ok so the
    /// desktop app can distinguish "no profiles yet" from "command
    /// failed" via the JSON shape rather than process exit code.
    fn bail_unavailable(&self, target: Option<&str>, reason: &str) -> Result<()> {
        if self.output.is_json() {
            emit_json_object(&json!({
                "available": false,
                "target": target,
                "reason": reason,
            }));
        } else {
            print_info(reason, OutputLevel::Normal);
        }
        Ok(())
    }

    /// The target whose stone manifest `--list` reads.
    ///
    /// Delegates to [`resolve_config_target`] so this command agrees with the
    /// rest of the CLI -- and with the interpolation that produced its own
    /// composed config, which reads AVOCADO_TARGET too. A local
    /// flag-then-`default_target` chain here made the two disagree.
    fn resolve_target(&self, config: &Config) -> Option<String> {
        resolve_config_target(self.target.as_deref(), config)
    }

    /// Spin up a one-shot container with the project's SDK volume
    /// mounted and cat the stone manifest. Returns the file contents
    /// or `None` if the file isn't present (which is the common
    /// "SDK install didn't write one for this target" case).
    ///
    /// The shell command writes to a temp variable so we can detect
    /// "file not found" without docker treating the cat failure as a
    /// container exit error (which would yield empty stdout AND a
    /// non-zero exit, indistinguishable from a real read failure).
    pub(crate) async fn read_stone_manifest(
        container_tool: &str,
        volume_name: &str,
        sdk_image: &str,
        target: &str,
    ) -> Result<Option<String>> {
        // `$AVOCADO_SDK_PREFIX` resolves to `<vol>/<target>/sdk/<arch>`
        // inside the container; `<arch>` is `uname -m`. Glob covers
        // both x86_64 and aarch64 layouts. The sentinel string lets us
        // distinguish "no file" from "empty file" without needing two
        // round trips.
        let script = format!(
            "f=$(ls /opt/_avocado/{target}/sdk/*/stone/stone-{target}.json 2>/dev/null | head -n 1); \
             if [ -z \"$f\" ]; then echo __AVOCADO_NO_STONE__; else cat \"$f\"; fi"
        );

        let out = crate::utils::container::SessionContainers::volume_exec(
            container_tool,
            &format!("{volume_name}:/opt/_avocado:ro"),
            sdk_image,
            &["/bin/sh", "-c", &script],
        )
        .context("failed to read the stone manifest from the volume")?;

        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            anyhow::bail!("docker exited {}: {stderr}", out.status);
        }
        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if stdout.contains("__AVOCADO_NO_STONE__") {
            return Ok(None);
        }
        Ok(Some(stdout))
    }
}

// MARK: stone manifest schema (subset we care about).
//
// Example shape (from meta-avocado-qcom/stone/stone-rubikpi3.json):
// {
//   "runtime": { "provision_default": "ufs", ... },
//   "provision": {
//     "profiles": {
//       "ufs":  { "script": "stone-provision-ufs.sh" },
//       "noop": { "script": "stone-provision-noop.sh" }
//     }
//   }
// }

#[derive(Debug, Deserialize)]
struct StoneManifest {
    runtime: Option<RuntimeSection>,
    provision: Option<ProvisionSection>,
}

/// Each provision profile's Rubicon run profiles, and whether each run
/// profile is the project's own or comes from an extension. The project's
/// names are interpolated for `target` as the composed config's are, so
/// `boot-check-{{ avocado.target }}` is its own once it reads `boot-check-jetson`.
fn rubicon_refs(config: &Config, config_path: &str, target: Option<&str>) -> JsonValue {
    let own: BTreeSet<String> = std::fs::read_to_string(config_path)
        .ok()
        .and_then(|c| serde_yaml::from_str::<serde_yaml::Value>(&c).ok())
        .and_then(|mut v| {
            crate::utils::interpolation::interpolate_config(&mut v, target, None).ok()?;
            v.get("rubicon")?.get("run")?.as_mapping().map(|m| {
                m.keys()
                    .filter_map(|k| k.as_str().map(String::from))
                    .collect()
            })
        })
        .unwrap_or_default();
    let refs = config
        .provision_profiles
        .iter()
        .flatten()
        .filter_map(|(name, p)| {
            let r = p.rubicon.as_ref()?;
            let side = |n: &Option<String>| {
                n.as_ref().map(|n| {
                    let from = if own.contains(n) {
                        "project"
                    } else {
                        "extension"
                    };
                    json!({"name": n, "from": from})
                })
            };
            Some((
                name.clone(),
                json!({"before": side(&r.before), "after": side(&r.after)}),
            ))
        })
        .collect::<serde_json::Map<_, _>>();
    JsonValue::Object(refs)
}

/// The profile stone runs when `--profile` is not given
/// (`runtime.provision_default` in the stone manifest).
pub fn stone_default_profile(manifest_json: &str) -> Option<String> {
    serde_json::from_str::<StoneManifest>(manifest_json)
        .ok()?
        .runtime?
        .provision_default
}

#[derive(Debug, Deserialize)]
struct RuntimeSection {
    provision_default: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ProvisionSection {
    profiles: BTreeMap<String, ProfileEntry>,
    /// Named env blocks. Values may contain `${VAR}` placeholders that
    /// reference entries in `fields`. Profiles select which blocks to
    /// activate via their own `envs` list.
    #[serde(default)]
    envs: BTreeMap<String, BTreeMap<String, String>>,
    /// Field metadata describing the variables that may appear in the
    /// env blocks above. Keyed by variable name (matches `${VAR}`).
    #[serde(default)]
    fields: BTreeMap<String, ProvisionField>,
}

#[derive(Debug, Deserialize)]
struct ProfileEntry {
    script: Option<String>,
    /// Names of env blocks (from `provision.envs`) this profile
    /// enables. Inline blocks aren't surfaced for form rendering —
    /// they have no field metadata to drive UI.
    #[serde(default)]
    envs: Vec<JsonValue>,
    /// Profile-level switches. Only `dry_run` is read here.
    #[serde(default)]
    config: Option<JsonValue>,
}

/// Mirrors the stone manifest's `provision.fields.<name>` entries.
/// `default` is intentionally `JsonValue` so the type-specific shape
/// (bool / string / number) round-trips to the desktop without us
/// re-encoding it.
#[derive(Debug, Deserialize)]
struct ProvisionField {
    #[serde(rename = "type")]
    field_type: String,
    #[serde(default)]
    label: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    required: bool,
    #[serde(default)]
    default: Option<JsonValue>,
}

/// Refuse `--dry-run` unless the chosen profile declares `config.dry_run: true`.
///
/// Only a JSON `true` counts; absent, null, false and non-bool values all mean
/// the profile's script does not honor `AVOCADO_PROVISION_DRY_RUN`, so running
/// it would write the target. `profile` of `None` resolves to the manifest's
/// `runtime.provision_default`. Pure over the manifest text so the gate is
/// testable without starting a container.
pub fn require_dry_run_support(manifest_json: &str, profile: Option<&str>) -> Result<()> {
    let manifest: StoneManifest = serde_json::from_str(manifest_json)
        .with_context(|| "Failed to parse stone manifest JSON")?;
    let name = match profile {
        Some(p) => p.to_string(),
        None => manifest
            .runtime
            .as_ref()
            .and_then(|r| r.provision_default.clone())
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "--dry-run needs a provision profile that declares `config.dry_run: true`, \
                     but none was given and the stone manifest names no default profile"
                )
            })?,
    };
    let declared = manifest
        .provision
        .as_ref()
        .and_then(|p| p.profiles.get(&name))
        .and_then(|e| e.config.as_ref())
        .and_then(|c| c.get("dry_run"))
        .and_then(JsonValue::as_bool)
        == Some(true);
    if !declared {
        anyhow::bail!(
            "--dry-run is not supported by provision profile '{name}': its stone manifest entry \
             does not declare `config.dry_run: true`, so its script would write the target. \
             Run without --dry-run, or pick a profile that declares it."
        );
    }
    Ok(())
}

/// Container-free half of the `--dry-run` gate. Returns the profile name the
/// run will actually use (`None` means the manifest default) or refuses.
///
/// The script reads `AVOCADO_PROVISION_PROFILE` from the effective env.
/// `build_env_vars` in `main.rs` writes `--profile` into that env after
/// parsing `--env`, so `--profile` wins and the two match whenever it is
/// given; an `--env` value only decides the profile when no `--profile` is
/// given. An empty value counts as unset, as the scripts' `${VAR:-}`
/// expansion does.
///
/// Stone include paths (`stone_include_paths` on the runtime or one of its
/// extensions, or an `AVOCADO_STONE_INCLUDE_PATHS` env var) are refused: the
/// provision hook puts them ahead of the staged stone dir in
/// `stone provision -i`, and stone takes the first `manifest.json` and profile
/// script it finds, so the gate could approve the staged manifest while a
/// project-supplied one or its script runs.
pub fn dry_run_preflight(
    env: Option<&std::collections::HashMap<String, String>>,
    provision_profile: Option<&str>,
    config_stone_include_paths: Option<&str>,
) -> Result<Option<String>> {
    let non_empty = |k: &str| env.and_then(|e| e.get(k)).filter(|v| !v.is_empty());
    if config_stone_include_paths.is_some_and(|p| !p.is_empty())
        || non_empty("AVOCADO_STONE_INCLUDE_PATHS").is_some()
    {
        anyhow::bail!(
            "--dry-run cannot be verified with stone include paths set (AVOCADO_STONE_INCLUDE_PATHS \
             or `stone_include_paths` on the runtime or one of its extensions): stone provision \
             searches them before the \
             staged stone dir, so a manifest or profile script there would run unchecked. Run \
             without --dry-run, or drop the include paths."
        );
    }
    Ok(non_empty("AVOCADO_PROVISION_PROFILE").cloned().or_else(|| {
        provision_profile
            .filter(|p| !p.is_empty())
            .map(str::to_string)
    }))
}

/// Refuse `--dry-run` when the merged container args (SDK, profile and CLI
/// args, which reach the provision container after the generated env) would
/// supply stone include paths or an `--env-file`. [`dry_run_preflight`] only
/// sees the config and `--env` map, so `-e AVOCADO_STONE_INCLUDE_PATHS=...`
/// there would put an unchecked manifest ahead of the staged one, and an env
/// file can set the same variable or the profile without the gate seeing it.
pub fn dry_run_container_args_preflight(args: Option<&[String]>) -> Result<()> {
    let Some(args) = args else { return Ok(()) };
    let (set, env_file) = crate::utils::container::scan_env_args(args);
    if set
        .iter()
        .any(|(k, v)| k == "AVOCADO_STONE_INCLUDE_PATHS" && v.as_deref() != Some(""))
    {
        anyhow::bail!(
            "--dry-run cannot be verified with stone include paths set in container args \
             (-e AVOCADO_STONE_INCLUDE_PATHS): stone provision searches them before the staged \
             stone dir, so a manifest or profile script there would run unchecked. Run without \
             --dry-run, or drop the argument."
        );
    }
    if env_file {
        anyhow::bail!(
            "--dry-run cannot be verified with --env-file in container args: the file can set \
             stone include paths or the provision profile, which the gate does not read. Run \
             without --dry-run, or pass the variables with --env."
        );
    }
    Ok(())
}

/// The `manifest.json` that `stone provision` loads for `runtime` when no
/// stone include paths are set: the copy `stone create` staged at build time,
/// which already reflects a custom `stone_manifest`. The SDK's
/// `stone-<target>.json` is only the build-time input, and can be newer than
/// the staged copy after an SDK upgrade without a rebuild.
pub fn staged_stone_manifest_path(target: &str, runtime: &str) -> String {
    format!("/opt/_avocado/{target}/output/runtimes/{runtime}/stone/manifest.json")
}

/// The SDK volume the provisioning run uses. `SdkContainer` keys it on the
/// working directory, so the gate reads `.avocado-state` there too: beside
/// `-C configs/avocado.yaml` it would miss the root's volume, or inspect a
/// different one when both directories hold a state file.
fn dry_run_volume_state() -> Result<VolumeState> {
    VolumeState::load_from_current_dir()?.ok_or_else(|| {
        anyhow::anyhow!(
            "--dry-run cannot be verified, stone manifest could not be read: SDK not yet installed. Run `avocado install` first."
        )
    })
}

/// Read the staged stone manifest for `runtime` from the project's SDK volume
/// and apply [`require_dry_run_support`]. The manifest read is a read-only
/// `cat` in a one-shot container; no provisioning container has started yet.
pub async fn ensure_dry_run_supported(
    config: &Config,
    target: &str,
    runtime: &str,
    profile: Option<&str>,
) -> Result<()> {
    let sdk_image = config.get_sdk_image().ok_or_else(|| {
        anyhow::anyhow!("--dry-run cannot be verified, stone manifest could not be read: avocado.yaml has no `sdk.image` set")
    })?;
    let volume = dry_run_volume_state()?;
    let path = staged_stone_manifest_path(target, runtime);
    // The path goes in as `$1`, not spliced into the script, so a runtime name
    // never reaches the shell as code.
    let out = crate::utils::container::SessionContainers::volume_exec(
        &volume.container_tool,
        &format!("{}:/opt/_avocado:ro", volume.volume_name),
        sdk_image,
        &[
            "/bin/sh",
            "-c",
            "if [ -f \"$1\" ]; then cat \"$1\"; else echo __AVOCADO_NO_STONE__; fi",
            "sh",
            &path,
        ],
    )
    .context("--dry-run cannot be verified, stone manifest could not be read")?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        anyhow::bail!(
            "--dry-run cannot be verified, stone manifest could not be read: docker exited {}: {stderr}",
            out.status
        );
    }
    let raw = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if raw.contains("__AVOCADO_NO_STONE__") {
        anyhow::bail!(
            "--dry-run cannot be verified, stone manifest could not be read: no staged manifest at \
             {path}. Run `avocado build` for runtime '{runtime}' first."
        );
    }
    require_dry_run_support(&raw, profile)
}

/// Walk a profile's env-block references and return the field
/// metadata for every `${VAR}` placeholder it resolves to. Inline env
/// blocks (objects directly in the profile's `envs` list rather than
/// named string references) are intentionally ignored — they don't
/// participate in the form-rendering flow because they have no
/// declared field metadata.
///
/// The returned list is stable: fields appear in the order they're
/// first encountered while walking the named env blocks, with
/// duplicates suppressed.
fn resolve_profile_fields(prov: &ProvisionSection, profile: &ProfileEntry) -> Vec<JsonValue> {
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut out: Vec<JsonValue> = Vec::new();

    for env_ref in &profile.envs {
        let JsonValue::String(block_name) = env_ref else {
            continue;
        };
        let Some(block) = prov.envs.get(block_name) else {
            continue;
        };
        for value in block.values() {
            for var in extract_placeholders(value) {
                if !seen.insert(var.clone()) {
                    continue;
                }
                if let Some(field) = prov.fields.get(&var) {
                    out.push(json!({
                        "name": var,
                        "type": field.field_type,
                        "label": field.label,
                        "description": field.description,
                        "required": field.required,
                        "default": field.default,
                    }));
                }
            }
        }
    }
    out
}

/// Extract `${VAR}` placeholders from a string. Supports multiple
/// placeholders per value; ignores `$VAR` (no braces) and `$$` escapes
/// since the manifest convention is to always use `${...}`.
fn extract_placeholders(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = s.as_bytes();
    let mut i = 0;
    while i + 1 < bytes.len() {
        if bytes[i] == b'$' && bytes[i + 1] == b'{' {
            if let Some(end) = s[i + 2..].find('}') {
                let var = &s[i + 2..i + 2 + end];
                if !var.is_empty() {
                    out.push(var.to_string());
                }
                i += 2 + end + 1;
                continue;
            }
        }
        i += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serial_test::serial;

    #[test]
    fn rubicon_refs_say_where_each_run_profile_comes_from() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("avocado.yaml");
        // The project overrides `boot-check`; `enter` came from a BSP.
        std::fs::write(&path, "rubicon:\n  run:\n    boot-check: []\n").unwrap();
        let composed: Config = serde_yaml::from_str(
            "rubicon:\n  run:\n    enter: []\n    boot-check: []\n\
             provision:\n  tegraflash:\n    rubicon: { before: enter, after: boot-check }\n  usb: {}\n",
        )
        .unwrap();
        let r = rubicon_refs(&composed, path.to_str().unwrap(), None);
        assert_eq!(
            r,
            json!({"tegraflash": {
                "before": {"name": "enter", "from": "extension"},
                "after": {"name": "boot-check", "from": "project"},
            }})
        );
    }

    #[test]
    fn a_templated_project_run_profile_is_still_the_projects() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("avocado.yaml");
        std::fs::write(
            &path,
            "rubicon:\n  run:\n    \"boot-check-{{ avocado.target }}\": []\n",
        )
        .unwrap();
        let composed: Config = serde_yaml::from_str(
            "rubicon:\n  run:\n    boot-check-jetson: []\n\
             provision:\n  p:\n    rubicon: { after: boot-check-jetson }\n",
        )
        .unwrap();
        let r = rubicon_refs(&composed, path.to_str().unwrap(), Some("jetson"));
        assert_eq!(r["p"]["after"]["from"], "project");
    }

    /// The command under test — only `target` matters for resolution.
    fn cmd(target: Option<&str>) -> ProfilesListCommand {
        ProfilesListCommand {
            config_path: "avocado.yaml".to_string(),
            target: target.map(str::to_string),
            output: OutputFormat::default(),
        }
    }

    // Regression: `--list` resolved the target with a local
    // flag-then-`default_target` chain that skipped AVOCADO_TARGET, so with
    // the env var set it read the manifest for a different target and blamed
    // the SDK install for the miss.
    #[test]
    #[serial]
    fn the_env_target_wins_over_default_target() {
        let config = Config::load_from_str("default_target: imx8mp-evk\n").unwrap();
        std::env::set_var("AVOCADO_TARGET", "rubikpi3");
        let resolved = cmd(None).resolve_target(&config);
        std::env::remove_var("AVOCADO_TARGET");
        assert_eq!(resolved.as_deref(), Some("rubikpi3"));
    }

    #[test]
    #[serial]
    fn an_explicit_flag_still_wins_over_the_env_target() {
        let config = Config::load_from_str("default_target: imx8mp-evk\n").unwrap();
        std::env::set_var("AVOCADO_TARGET", "rubikpi3");
        let resolved = cmd(Some("qemuarm64")).resolve_target(&config);
        std::env::remove_var("AVOCADO_TARGET");
        assert_eq!(resolved.as_deref(), Some("qemuarm64"));
    }

    #[test]
    #[serial]
    fn default_target_still_applies_when_nothing_overrides_it() {
        let config = Config::load_from_str("default_target: imx8mp-evk\n").unwrap();
        std::env::remove_var("AVOCADO_TARGET");
        assert_eq!(
            cmd(None).resolve_target(&config).as_deref(),
            Some("imx8mp-evk")
        );
    }

    #[test]
    fn the_missing_manifest_reason_names_the_target_and_where_it_came_from() {
        let reason = manifest_missing_reason("rubikpi3");
        assert!(reason.contains("rubikpi3"), "{reason}");
        // The miss is as often a target mix-up as an incomplete install, so
        // the text has to point at both, and at what sets the target.
        assert!(reason.contains("avocado install"), "{reason}");
        assert!(reason.contains("AVOCADO_TARGET"), "{reason}");
        assert!(reason.contains("default_target"), "{reason}");
    }

    #[test]
    fn extracts_placeholders() {
        assert_eq!(extract_placeholders("${FOO}"), vec!["FOO"]);
        assert_eq!(extract_placeholders("${A}/${B}"), vec!["A", "B"]);
        assert_eq!(extract_placeholders("plain"), Vec::<String>::new());
        assert_eq!(extract_placeholders("$FOO"), Vec::<String>::new());
        assert_eq!(extract_placeholders("${}"), Vec::<String>::new());
    }

    #[test]
    fn resolves_profile_fields_via_named_env_block() {
        let raw = r#"{
            "profiles": {
                "tegraflash": { "script": "x.sh", "envs": ["flash_options"] }
            },
            "envs": {
                "flash_options": {
                    "ERASE_NVME": "${ERASE_NVME}",
                    "BOARDCTL_TARGET": "${BOARDCTL_TARGET}"
                }
            },
            "fields": {
                "ERASE_NVME": { "type": "boolean", "label": "Erase NVMe", "default": false },
                "BOARDCTL_TARGET": { "type": "string", "required": true }
            }
        }"#;
        let prov: ProvisionSection = serde_json::from_str(raw).unwrap();
        let profile = prov.profiles.get("tegraflash").unwrap();
        let fields = resolve_profile_fields(&prov, profile);
        assert_eq!(fields.len(), 2);
        let names: Vec<_> = fields.iter().map(|f| f["name"].as_str().unwrap()).collect();
        assert!(names.contains(&"ERASE_NVME"));
        assert!(names.contains(&"BOARDCTL_TARGET"));
    }

    #[test]
    fn resolves_jetson_flash_options_with_full_field_metadata() {
        // Matches the shape we'll see from a real Jetson stone manifest:
        // one named env block referencing five fields, mixed bool/string,
        // mixed required/default. The resolved list should round-trip
        // every field's metadata and serialize stable JSON the desktop
        // can decode without further parsing.
        let raw = r#"{
            "profiles": {
                "tegraflash": {"script":"x.sh","envs":["flash_options"]}
            },
            "envs": {
                "flash_options": {
                    "ERASE_NVME": "${ERASE_NVME}",
                    "ERASE_EMMC": "${ERASE_EMMC}",
                    "ERASE_ONLY": "${ERASE_ONLY}",
                    "BOARDCTL_TARGET": "${BOARDCTL_TARGET}",
                    "BOARDCTL_SERIAL": "${BOARDCTL_SERIAL}"
                }
            },
            "fields": {
                "ERASE_NVME": {"type":"boolean","label":"Erase NVMe","required":false,"default":false},
                "ERASE_EMMC": {"type":"boolean","label":"Erase eMMC","required":false,"default":false},
                "ERASE_ONLY": {"type":"boolean","label":"Erase only","required":false,"default":false},
                "BOARDCTL_TARGET": {"type":"string","label":"boardctl target","required":false},
                "BOARDCTL_SERIAL": {"type":"string","label":"boardctl serial","required":false}
            }
        }"#;
        let prov: ProvisionSection = serde_json::from_str(raw).unwrap();
        let profile = prov.profiles.get("tegraflash").unwrap();
        let fields = resolve_profile_fields(&prov, profile);
        assert_eq!(fields.len(), 5);
        let by_name: std::collections::BTreeMap<&str, &JsonValue> = fields
            .iter()
            .map(|f| (f["name"].as_str().unwrap(), f))
            .collect();
        assert_eq!(by_name["ERASE_NVME"]["type"], "boolean");
        assert_eq!(by_name["ERASE_NVME"]["default"], false);
        assert_eq!(by_name["BOARDCTL_TARGET"]["type"], "string");
        assert_eq!(by_name["BOARDCTL_TARGET"]["default"], JsonValue::Null);
        assert_eq!(by_name["BOARDCTL_TARGET"]["required"], false);
    }

    #[test]
    fn ignores_inline_env_blocks_and_unknown_fields() {
        let raw = r#"{
            "profiles": {
                "noop": { "script": "n.sh" },
                "weird": { "script": "w.sh", "envs": [{"K": "${UNKNOWN}"}] }
            }
        }"#;
        let prov: ProvisionSection = serde_json::from_str(raw).unwrap();
        assert!(resolve_profile_fields(&prov, prov.profiles.get("noop").unwrap()).is_empty());
        assert!(resolve_profile_fields(&prov, prov.profiles.get("weird").unwrap()).is_empty());
    }

    // MARK: --dry-run support declared by the profile's `config.dry_run`.

    fn manifest_with(profile_body: &str) -> String {
        format!(
            r#"{{
                "runtime": {{ "provision_default": "dflt" }},
                "provision": {{ "profiles": {{ "p": {profile_body}, "dflt": {{ "script": "d.sh", "config": {{ "dry_run": true }} }} }} }}
            }}"#
        )
    }

    #[test]
    fn dry_run_is_accepted_for_a_profile_declaring_true() {
        let m = manifest_with(r#"{ "script": "s.sh", "config": { "dry_run": true } }"#);
        assert!(require_dry_run_support(&m, Some("p")).is_ok());
    }

    #[test]
    fn dry_run_is_refused_for_a_profile_with_no_config() {
        let m = manifest_with(r#"{ "script": "s.sh" }"#);
        assert!(require_dry_run_support(&m, Some("p")).is_err());
    }

    #[test]
    fn dry_run_is_refused_for_a_config_without_dry_run() {
        let m = manifest_with(r#"{ "script": "s.sh", "config": { "other": true } }"#);
        assert!(require_dry_run_support(&m, Some("p")).is_err());
    }

    #[test]
    fn dry_run_is_refused_for_a_profile_declaring_false() {
        let m = manifest_with(r#"{ "script": "s.sh", "config": { "dry_run": false } }"#);
        assert!(require_dry_run_support(&m, Some("p")).is_err());
    }

    #[test]
    fn dry_run_is_refused_for_null_and_non_bool_declarations() {
        for v in [r#""true""#, "1", "null", "[true]"] {
            let m = manifest_with(&format!(
                r#"{{ "script": "s.sh", "config": {{ "dry_run": {v} }} }}"#
            ));
            assert!(require_dry_run_support(&m, Some("p")).is_err(), "{v}");
        }
    }

    #[test]
    fn dry_run_is_refused_for_an_unknown_profile_naming_it() {
        let m = manifest_with(r#"{ "script": "s.sh" }"#);
        let err = require_dry_run_support(&m, Some("nope")).unwrap_err();
        assert!(format!("{err:#}").contains("nope"));
    }

    #[test]
    fn the_refusal_names_the_profile() {
        let m = manifest_with(r#"{ "script": "s.sh", "config": { "dry_run": false } }"#);
        let msg = format!("{:#}", require_dry_run_support(&m, Some("p")).unwrap_err());
        assert!(msg.contains("'p'"), "{msg}");
        assert!(msg.contains("--dry-run"), "{msg}");
    }

    #[test]
    fn no_profile_given_checks_the_manifest_default() {
        let m = manifest_with(r#"{ "script": "s.sh" }"#);
        assert!(require_dry_run_support(&m, None).is_ok());
        let no_default =
            r#"{ "provision": { "profiles": { "p": { "config": { "dry_run": true } } } } }"#;
        assert!(require_dry_run_support(no_default, None).is_err());
    }

    #[test]
    fn an_unparseable_manifest_is_refused() {
        assert!(require_dry_run_support("not json", Some("p")).is_err());
    }
    // MARK: --dry-run preflight (effective profile + custom manifest).

    fn env(pairs: &[(&str, &str)]) -> std::collections::HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn preflight_profile_flag_only() {
        let e = env(&[("AVOCADO_PROVISION_PROFILE", "a")]);
        assert_eq!(
            dry_run_preflight(Some(&e), Some("a"), None).unwrap(),
            Some("a".to_string())
        );
        assert_eq!(
            dry_run_preflight(None, Some("a"), None).unwrap(),
            Some("a".to_string())
        );
    }

    #[test]
    fn preflight_env_only_is_the_profile_checked() {
        let e = env(&[("AVOCADO_PROVISION_PROFILE", "emmc")]);
        assert_eq!(
            dry_run_preflight(Some(&e), None, None).unwrap(),
            Some("emmc".to_string())
        );
    }

    #[test]
    fn preflight_neither_falls_back_to_manifest_default() {
        assert_eq!(dry_run_preflight(None, None, None).unwrap(), None);
        let e = env(&[("AVOCADO_PROVISION_PROFILE", "")]);
        assert_eq!(dry_run_preflight(Some(&e), None, None).unwrap(), None);
    }

    // The gate reads the staged copy `stone create` wrote at build time, which
    // already reflects a custom manifest, so a custom manifest is no longer a
    // reason to refuse.
    #[test]
    fn preflight_accepts_a_custom_stone_manifest() {
        let e = env(&[("AVOCADO_STONE_MANIFEST", "/opt/src/m.json")]);
        assert_eq!(
            dry_run_preflight(Some(&e), Some("p"), None).unwrap(),
            Some("p".to_string())
        );
    }

    #[test]
    fn preflight_refuses_config_stone_include_paths() {
        let err = dry_run_preflight(None, Some("p"), Some("/opt/src/stone")).unwrap_err();
        assert!(
            format!("{err:#}").contains("stone include paths"),
            "{err:#}"
        );
    }

    #[test]
    fn preflight_refuses_env_stone_include_paths() {
        let e = env(&[("AVOCADO_STONE_INCLUDE_PATHS", "/opt/src/stone")]);
        let err = dry_run_preflight(Some(&e), Some("p"), None).unwrap_err();
        assert!(
            format!("{err:#}").contains("stone include paths"),
            "{err:#}"
        );
    }

    // `SdkContainer` keys the provisioning volume on the working directory, so
    // `avocado provision -C configs/avocado.yaml --dry-run` from the project
    // root must read the root's state file, not one beside the config file.
    #[test]
    #[serial]
    fn dry_run_gate_reads_volume_state_from_the_working_directory() {
        let root = tempfile::tempdir().unwrap();
        let root_path = root.path().canonicalize().unwrap();
        let configs = root_path.join("configs");
        std::fs::create_dir_all(&configs).unwrap();
        VolumeState::new(root_path.clone(), "docker".to_string())
            .save_to_dir(&root_path)
            .unwrap();

        let prev = std::env::current_dir().unwrap();
        std::env::set_current_dir(&root_path).unwrap();
        let from_root = dry_run_volume_state();
        std::env::set_current_dir(&configs).unwrap();
        let from_configs = dry_run_volume_state();
        std::env::set_current_dir(prev).unwrap();

        assert!(from_root.is_ok(), "{:?}", from_root.err());
        let err = from_configs.unwrap_err();
        assert!(
            format!("{err:#}").contains("SDK not yet installed"),
            "{err:#}"
        );
    }

    #[test]
    fn container_args_refuse_stone_include_paths_in_any_env_form() {
        for form in [
            &["-e AVOCADO_STONE_INCLUDE_PATHS=/opt/src/custom-stone"][..],
            &["--env=AVOCADO_STONE_INCLUDE_PATHS=/x"],
            &["-e", "AVOCADO_STONE_INCLUDE_PATHS"],
        ] {
            let args: Vec<String> = form.iter().map(|s| s.to_string()).collect();
            let err = dry_run_container_args_preflight(Some(&args)).unwrap_err();
            assert!(
                format!("{err:#}").contains("stone include paths"),
                "{form:?}: {err:#}"
            );
        }
    }

    #[test]
    fn container_args_refuse_an_env_file() {
        for form in [&["--env-file /p/e.env"][..], &["--env-file=/p/e.env"]] {
            let args: Vec<String> = form.iter().map(|s| s.to_string()).collect();
            let err = dry_run_container_args_preflight(Some(&args)).unwrap_err();
            assert!(
                format!("{err:#}").contains("--env-file"),
                "{form:?}: {err:#}"
            );
        }
    }

    #[test]
    fn container_args_allow_unrelated_env_and_empty_include_paths() {
        let args: Vec<String> = [
            "-e FOO=1",
            "-e AVOCADO_STONE_INCLUDE_PATHS=",
            "--privileged",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        assert!(dry_run_container_args_preflight(Some(&args)).is_ok());
        assert!(dry_run_container_args_preflight(None).is_ok());
    }

    #[test]
    fn preflight_empty_stone_include_paths_are_unset() {
        let e = env(&[("AVOCADO_STONE_INCLUDE_PATHS", "")]);
        assert!(dry_run_preflight(Some(&e), Some("p"), Some("")).is_ok());
    }

    // `avocado-provision-<machine>` passes this dir as the last `-i` to
    // `stone provision`, which loads the first `manifest.json` across its -i
    // dirs. With no include paths it is the only dir, so this is the file the
    // run loads.
    #[test]
    fn staged_manifest_is_the_runtime_stone_dir_provision_reads() {
        assert_eq!(
            staged_stone_manifest_path("imx93-frdm", "dev"),
            "/opt/_avocado/imx93-frdm/output/runtimes/dev/stone/manifest.json"
        );
    }
}
