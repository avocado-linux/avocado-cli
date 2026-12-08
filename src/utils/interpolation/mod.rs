//! Configuration interpolation utilities for Avocado CLI.
//!
//! Provides template interpolation for YAML configuration files using {{ }} syntax.
//!
//! # Interpolation Contexts
//!
//! This module supports three interpolation contexts, each organized in its own sub-module:
//!
//! ## [`env`](mod@env) - Environment Variables
//! ```yaml
//! value: "{{ env.MY_VAR }}"
//! ```
//! - Looks up variables from the caller's environment
//! - Outputs a warning if variable is not set
//! - Replaces with empty string when missing
//!
//! ## [`config`] - Config Self-References
//! ```yaml
//! base: "value"
//! derived: "{{ config.base }}"
//! nested: "{{ config.some.deep.path }}"
//! distro:
//!   channel: apollo-edge
//! sdk:
//!   image: "docker.io/avocadolinux/sdk:{{ config.distro.channel }}"
//! ```
//! - Navigates the YAML tree using dot notation
//! - Returns an error if path doesn't exist (fatal)
//! - Converts non-string values to strings
//! - References are scoped to the current config being interpolated
//!
//! ## [`avocado`] - Computed Internal Values
//! ```yaml
//! target_pkg: "pkg-{{ avocado.target }}"
//! distro_image: "sdk:{{ avocado.distro.channel }}"
//! version_ref: "{{ avocado.distro.version }}"
//! ext_ver: "{{ avocado.extensions.my-ext.version }}"
//! ```
//! - Provides access to computed values from the main config
//! - `avocado.target` - Target architecture (CLI > env > config precedence)
//! - `avocado.distro.version` - Distro version from the main config
//! - `avocado.distro.channel` - Distro channel from the main config
//! - `avocado.extensions.<name>.<field>` - Merged extension field value
//! - Leaves template as-is if value unavailable
//! - Never produces errors (CLI handles validation)
//! - Ensures all configs use the same distro values from the main config
//!
//! # Features
//!
//! - **Nested interpolation**: Templates can produce templates
//! - **Recursive resolution**: Multiple passes until stable
//! - **Circular detection**: Max 100 iterations
//! - **Multiple templates**: Multiple templates in single value

use anyhow::Result;
use regex::Regex;
use serde_yaml::Value;
use std::collections::HashSet;

pub mod avocado;
pub mod config;
pub mod env;

// Re-export AvocadoContext for convenience
pub use avocado::set_cli_target_board_override;
pub use avocado::AvocadoContext;

const MAX_ITERATIONS: usize = 100;

/// Interpolate a simple string with the target value.
///
/// This is a lightweight interpolation for extension names and other strings
/// that only need `{{ avocado.target }}` interpolation without the full config context.
///
/// # Arguments
/// * `input` - The string to interpolate
/// * `target` - The target architecture value
///
/// # Returns
/// The interpolated string with `{{ avocado.target }}` replaced
///
/// # Examples
/// ```
/// # use avocado_cli::utils::interpolation::interpolate_name;
/// let result = interpolate_name("my-ext-{{ avocado.target }}", "raspberrypi4");
/// assert_eq!(result, "my-ext-raspberrypi4");
/// ```
pub fn interpolate_name(input: &str, target: &str) -> String {
    let re = Regex::new(r"\{\{\s*avocado\.target\s*\}\}").unwrap();
    re.replace_all(input, target).to_string()
}

/// Interpolate configuration values in a YAML structure.
///
/// This function recursively walks the YAML structure and replaces template strings
/// with their resolved values. It supports nested interpolation and will continue
/// iterating until no more templates can be resolved.
///
/// # Arguments
/// * `yaml_value` - The YAML value to interpolate (modified in place)
/// * `cli_target` - Optional CLI target value for avocado.target interpolation
/// * `cli_target_board` - Optional CLI target board override for
///   avocado.target_board interpolation
///
/// # Returns
/// Result indicating success or error if config references cannot be resolved
///
/// # Examples
/// ```
/// # use avocado_cli::utils::interpolation::interpolate_config;
/// let mut config = serde_yaml::from_str(r#"
/// base: "value"
/// derived: "{{ config.base }}"
/// "#).unwrap();
///
/// interpolate_config(&mut config, None, None).unwrap();
/// assert_eq!(config.get("derived").unwrap().as_str().unwrap(), "value");
/// ```
pub fn interpolate_config(
    yaml_value: &mut Value,
    cli_target: Option<&str>,
    cli_target_board: Option<&str>,
) -> Result<()> {
    // Fold `distro.target-<name>:` first, so `{{ config.distro.* }}` and the
    // deserialized config follow the target's release/channel too.
    let mut target = AvocadoContext::resolve_target_value(yaml_value, cli_target);
    // A templated `default_target` (e.g. `{{ env.BOARD }}`) names its target
    // only once resolved. Resolve just that string: nothing else is expanded
    // yet, so no field sees the base distro before the fold.
    for _ in 0..MAX_ITERATIONS {
        let Some(t) = target.as_deref().filter(|t| t.contains("{{")) else {
            break;
        };
        let resolved = preprocess_text(t, yaml_value, &AvocadoContext::new())?;
        if resolved == t {
            break;
        }
        target = Some(resolved);
    }
    if let Some(distro) = yaml_value.get_mut("distro") {
        *distro = avocado::distro_for_target(distro, target.as_deref());
    }
    let context = AvocadoContext::from_main_config(yaml_value, cli_target, cli_target_board);
    interpolate_config_with_context(yaml_value, &context)
}

/// Interpolate configuration values using a pre-built avocado context.
///
/// This is the preferred method when interpolating multiple configs that should
/// share the same avocado context (e.g., main config + extension configs).
///
/// # Arguments
/// * `yaml_value` - The YAML value to interpolate (modified in place)
/// * `context` - The avocado context with pre-resolved values from the main config
///
/// # Returns
/// Result indicating success or error if config references cannot be resolved
///
/// # Examples
/// ```
/// # use avocado_cli::utils::interpolation::{interpolate_config_with_context, AvocadoContext};
/// let main_config = serde_yaml::from_str(r#"
/// distro:
///   version: "1.0.0"
///   channel: "stable"
/// "#).unwrap();
///
/// // Create context from main config
/// let context = AvocadoContext::from_main_config(&main_config, Some("x86_64"), None);
///
/// // Use context to interpolate an extension config
/// let mut ext_config = serde_yaml::from_str(r#"
/// image: "sdk:{{ avocado.distro.channel }}"
/// "#).unwrap();
///
/// interpolate_config_with_context(&mut ext_config, &context).unwrap();
/// assert_eq!(ext_config.get("image").unwrap().as_str().unwrap(), "sdk:stable");
/// ```
pub fn interpolate_config_with_context(
    yaml_value: &mut Value,
    context: &AvocadoContext,
) -> Result<()> {
    let mut iteration = 0;
    let mut changed = true;
    let mut previous_states: Vec<String> = Vec::new();

    // Keep iterating until no more changes or we hit the iteration limit
    while changed && iteration < MAX_ITERATIONS {
        // Serialize current state to detect cycles
        let current_state = serde_yaml::to_string(yaml_value)?;

        // Check if we've seen this exact state before (cycle detection)
        if previous_states.contains(&current_state) {
            // Find which templates are stuck in a cycle
            anyhow::bail!(
                "Circular reference detected: configuration contains templates that reference each other in a cycle. \
                 This typically happens when config values reference each other (e.g., a: '{{{{ config.b }}}}', b: '{{{{ config.a }}}}')"
            );
        }

        previous_states.push(current_state);

        // Clone the value to use as root for lookups
        let root = yaml_value.clone();
        // Create a new resolving stack for each iteration
        let mut resolving_stack = HashSet::new();
        // Start with empty path at root level
        let path: Vec<String> = Vec::new();
        changed = interpolate_value(yaml_value, &root, context, &mut resolving_stack, &path)?;
        iteration += 1;
    }

    if iteration >= MAX_ITERATIONS {
        anyhow::bail!(
            "Maximum interpolation iterations ({MAX_ITERATIONS}) exceeded. Possible circular reference detected."
        );
    }

    Ok(())
}

/// Preprocess `{{ ... }}` templates inside arbitrary file contents (e.g. an
/// overlay file), using the same `env.`/`config.`/`avocado.` resolution as the
/// YAML interpolator.
///
/// `root` is the composed config tree (for `{{ config.* }}`); `context` carries
/// the resolved target/board/distro values (for `{{ avocado.* }}`). Missing
/// `env.*` variables warn and resolve to an empty string, identical to
/// `avocado.yaml` interpolation. Input that contains no templates is returned
/// unchanged.
///
/// Runs in *lenient* mode: a `{{ ... }}` whose context isn't one of ours (e.g.
/// Go/Jinja/Helm template syntax an overlay file legitimately ships) is left
/// untouched instead of aborting the build. Only `env`/`config`/`avocado`
/// templates are substituted.
pub fn preprocess_text(input: &str, root: &Value, context: &AvocadoContext) -> Result<String> {
    let mut resolving_stack = HashSet::new();
    let path: Vec<String> = Vec::new();
    Ok(interpolate_string(
        input,
        root,
        context,
        &mut resolving_stack,
        &path,
        &YamlLocation::Value,
        true,
    )?
    .unwrap_or_else(|| input.to_string()))
}

/// Represents where in the YAML structure a template was found.
#[derive(Clone, Debug)]
enum YamlLocation {
    /// Template found in a mapping key
    Key(String),
    /// Template found in a value
    Value,
}

/// Format a YAML path for display in error messages.
fn format_yaml_path(path: &[String], location: &YamlLocation) -> String {
    if path.is_empty() {
        match location {
            YamlLocation::Key(key) => format!("key \"{key}\""),
            YamlLocation::Value => "root value".to_string(),
        }
    } else {
        let path_str = path.join(".");
        match location {
            YamlLocation::Key(key) => format!("{path_str}.\"{key}\" (key)"),
            YamlLocation::Value => path_str,
        }
    }
}

/// Recursively interpolate a single value.
///
/// # Arguments
/// * `value` - The current value to interpolate
/// * `root` - The root YAML value for config references
/// * `context` - The avocado context
/// * `resolving_stack` - Set of templates currently being resolved (for cycle detection)
/// * `path` - The current YAML path for error messages
///
/// # Returns
/// Result with a boolean indicating if any changes were made
fn interpolate_value(
    value: &mut Value,
    root: &Value,
    context: &AvocadoContext,
    resolving_stack: &mut HashSet<String>,
    path: &[String],
) -> Result<bool> {
    let mut changed = false;

    match value {
        Value::String(s) => {
            let location = YamlLocation::Value;
            if let Some(new_value) =
                interpolate_string(s, root, context, resolving_stack, path, &location, false)?
            {
                *s = new_value;
                changed = true;
            }
        }
        Value::Mapping(map) => {
            // First, collect keys that need interpolation
            // We can't mutate keys in place, so we need to rebuild entries with new keys
            let mut keys_to_replace: Vec<(Value, Value, Value)> = Vec::new();

            for (k, v) in map.iter() {
                if let Value::String(key_str) = k {
                    let location = YamlLocation::Key(key_str.clone());
                    if let Some(new_key) = interpolate_string(
                        key_str,
                        root,
                        context,
                        resolving_stack,
                        path,
                        &location,
                        false,
                    )? {
                        keys_to_replace.push((k.clone(), Value::String(new_key), v.clone()));
                    }
                }
            }

            // Apply key replacements
            for (old_key, new_key, value) in keys_to_replace {
                map.remove(&old_key);
                map.insert(new_key, value);
                changed = true;
            }

            // Then interpolate all values (including newly inserted ones)
            for (k, v) in map.iter_mut() {
                let key_str = match k {
                    Value::String(s) => s.clone(),
                    _ => format!("{k:?}"),
                };
                let mut child_path = path.to_vec();
                child_path.push(key_str);
                if interpolate_value(v, root, context, resolving_stack, &child_path)? {
                    changed = true;
                }
            }
        }
        Value::Sequence(seq) => {
            for (idx, item) in seq.iter_mut().enumerate() {
                let mut child_path = path.to_vec();
                child_path.push(format!("[{idx}]"));
                if interpolate_value(item, root, context, resolving_stack, &child_path)? {
                    changed = true;
                }
            }
        }
        _ => {
            // Other types (numbers, bools, null) don't need interpolation
        }
    }

    Ok(changed)
}

/// Interpolate a string value by replacing all template expressions.
///
/// # Arguments
/// * `input` - The input string that may contain templates
/// * `root` - The root YAML value for config references
/// * `context` - The avocado context
/// * `resolving_stack` - Set of templates currently being resolved (for cycle detection)
/// * `path` - The current YAML path for error messages
/// * `location` - Whether this is a key or value
///
/// # Returns
/// Result with Option<String> - Some(new_string) if changes were made, None if no templates found
fn interpolate_string(
    input: &str,
    root: &Value,
    context: &AvocadoContext,
    resolving_stack: &mut HashSet<String>,
    path: &[String],
    location: &YamlLocation,
    lenient: bool,
) -> Result<Option<String>> {
    // Regex to match {{ ... }} templates
    let re = Regex::new(r"\{\{\s*([^}]+)\s*\}\}").unwrap();

    if !re.is_match(input) {
        return Ok(None);
    }

    let mut result = input.to_string();
    let mut any_replaced = false;

    // Find all matches and replace them
    for capture in re.captures_iter(input) {
        let full_match = capture.get(0).unwrap().as_str();
        let template = capture.get(1).unwrap().as_str().trim();

        match resolve_template(template, root, context, resolving_stack, lenient) {
            Ok(Some(replacement)) => {
                result = result.replace(full_match, &replacement);
                any_replaced = true;
            }
            Ok(None) => {}
            Err(e) => {
                // Add context about where in the YAML this template was found
                let yaml_location = format_yaml_path(path, location);
                return Err(e.context(format!(
                    "in template '{{{{ {template} }}}}' at {yaml_location}"
                )));
            }
        }
    }

    if any_replaced {
        Ok(Some(result))
    } else {
        Ok(None)
    }
}

/// Resolve a single template expression by delegating to the appropriate context module.
///
/// # Arguments
/// * `template` - The template expression (e.g., "env.VAR" or "config.key")
/// * `root` - The root YAML value for config references
/// * `context` - The avocado context
/// * `resolving_stack` - Set of templates currently being resolved (for cycle detection)
///
/// # Returns
/// Result with Option<String> - Some(value) if resolved, None if should be left as-is
fn resolve_template(
    template: &str,
    root: &Value,
    context: &AvocadoContext,
    resolving_stack: &mut HashSet<String>,
    lenient: bool,
) -> Result<Option<String>> {
    // Check for circular reference
    if resolving_stack.contains(template) {
        anyhow::bail!(
            "Circular reference detected: template '{{{{ {template} }}}}' references itself. \
             Resolution chain: {}",
            resolving_stack
                .iter()
                .map(|t| format!("'{{{{ {t} }}}}'"))
                .collect::<Vec<_>>()
                .join(" -> ")
        );
    }

    // Add to resolving stack
    resolving_stack.insert(template.to_string());

    let parts: Vec<&str> = template.split('.').collect();

    if parts.is_empty() {
        resolving_stack.remove(template);
        anyhow::bail!("Invalid template syntax: empty template");
    }

    let context_name = parts[0];

    let result = match context_name {
        "env" => {
            if parts.len() < 2 {
                anyhow::bail!("Invalid env template: {template}");
            }
            let var_name = parts[1..].join(".");
            env::resolve(&var_name)
        }
        "config" => {
            if parts.len() < 2 {
                anyhow::bail!("Invalid config template: {template}");
            }
            let path = &parts[1..];
            config::resolve(root, path)
        }
        "avocado" => {
            if parts.len() < 2 {
                anyhow::bail!("Invalid avocado template: {template}");
            }
            // Pass the full path (excluding "avocado" prefix)
            let path = &parts[1..];
            avocado::resolve(path, root, Some(context))
        }
        _ => {
            if lenient {
                // Overlay preprocessing: a `{{ ... }}` whose context isn't one of
                // ours (e.g. Go/Jinja/Helm template syntax like `{{ .Values.x }}`
                // or `{{ range }}`) is left untouched rather than aborting the
                // build. Only our env/config/avocado templates are substituted.
                Ok(None)
            } else {
                anyhow::bail!(
                    "Unknown template context: {context_name}. Expected 'env', 'config', or 'avocado'"
                );
            }
        }
    };

    // Remove from resolving stack after resolution
    resolving_stack.remove(template);

    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use serial_test::serial;
    use std::env;

    fn parse_yaml(yaml: &str) -> Value {
        serde_yaml::from_str(yaml).unwrap()
    }

    #[test]
    #[serial]
    fn test_target_board_cli_override_end_to_end() {
        // The CLI override reaches `{{ avocado.target.board }}` through the
        // real interpolate_config seam and wins over AVOCADO_TARGET_BOARD.
        env::set_var("AVOCADO_TARGET_BOARD", "env-board");

        let mut config = parse_yaml(
            r#"
default_target: qemux86-64
image: "board-{{ avocado.target.board }}"
"#,
        );
        interpolate_config(&mut config, None, Some("flag-board")).unwrap();
        assert_eq!(
            config.get("image").unwrap().as_str().unwrap(),
            "board-flag-board"
        );

        // With no override, the env var still wins (unchanged behavior).
        let mut config = parse_yaml(
            r#"
default_target: qemux86-64
image: "board-{{ avocado.target.board }}"
"#,
        );
        interpolate_config(&mut config, None, None).unwrap();
        assert_eq!(
            config.get("image").unwrap().as_str().unwrap(),
            "board-env-board"
        );

        env::remove_var("AVOCADO_TARGET_BOARD");
    }

    #[test]
    fn test_basic_env_interpolation() {
        env::set_var("TEST_VAR", "test_value");

        let mut config = parse_yaml(
            r#"
key: "{{ env.TEST_VAR }}"
"#,
        );

        interpolate_config(&mut config, None, None).unwrap();

        assert_eq!(config.get("key").unwrap().as_str().unwrap(), "test_value");

        env::remove_var("TEST_VAR");
    }

    #[test]
    #[serial]
    fn test_missing_env_var() {
        env::remove_var("MISSING_VAR");

        let mut config = parse_yaml(
            r#"
key: "{{ env.MISSING_VAR }}"
"#,
        );

        // Should succeed but replace with empty string
        interpolate_config(&mut config, None, None).unwrap();

        assert_eq!(config.get("key").unwrap().as_str().unwrap(), "");
    }

    #[test]
    fn test_config_self_reference() {
        let mut config = parse_yaml(
            r#"
base: "base_value"
derived: "{{ config.base }}"
"#,
        );

        interpolate_config(&mut config, None, None).unwrap();

        assert_eq!(
            config.get("derived").unwrap().as_str().unwrap(),
            "base_value"
        );
    }

    #[test]
    fn test_config_nested_path() {
        let mut config = parse_yaml(
            r#"
nested:
  deep:
    value: "deep_value"
reference: "{{ config.nested.deep.value }}"
"#,
        );

        interpolate_config(&mut config, None, None).unwrap();

        assert_eq!(
            config.get("reference").unwrap().as_str().unwrap(),
            "deep_value"
        );
    }

    /// Helper to get the full error chain as a string for assertions.
    fn error_chain_string(err: &anyhow::Error) -> String {
        err.chain()
            .map(|e| e.to_string())
            .collect::<Vec<_>>()
            .join(": ")
    }

    #[test]
    fn test_missing_config_path() {
        let mut config = parse_yaml(
            r#"
reference: "{{ config.nonexistent.path }}"
"#,
        );

        // Should return an error with location context
        let result = interpolate_config(&mut config, None, None);
        assert!(result.is_err());
        let err = result.unwrap_err();
        let full_error = error_chain_string(&err);
        // Should include both the location and the "not found" message
        assert!(
            full_error.contains("not found"),
            "Expected 'not found' in error, got: {full_error}"
        );
        assert!(
            full_error.contains("reference"),
            "Expected 'reference' location in error, got: {full_error}"
        );
    }

    #[test]
    #[serial]
    fn test_avocado_target_from_cli() {
        let mut config = parse_yaml(
            r#"
target_ref: "{{ avocado.target }}"
"#,
        );

        interpolate_config(&mut config, Some("cli-target"), None).unwrap();

        assert_eq!(
            config.get("target_ref").unwrap().as_str().unwrap(),
            "cli-target"
        );
    }

    #[test]
    #[serial]
    fn test_avocado_target_from_env() {
        env::set_var("AVOCADO_TARGET", "env-target");

        let mut config = parse_yaml(
            r#"
target_ref: "{{ avocado.target }}"
"#,
        );

        interpolate_config(&mut config, None, None).unwrap();

        assert_eq!(
            config.get("target_ref").unwrap().as_str().unwrap(),
            "env-target"
        );

        env::remove_var("AVOCADO_TARGET");
    }

    #[test]
    #[serial]
    fn test_avocado_target_from_config() {
        env::remove_var("AVOCADO_TARGET");

        let mut config = parse_yaml(
            r#"
default_target: "config-target"
target_ref: "{{ avocado.target }}"
"#,
        );

        interpolate_config(&mut config, None, None).unwrap();

        assert_eq!(
            config.get("target_ref").unwrap().as_str().unwrap(),
            "config-target"
        );
    }

    #[test]
    #[serial]
    fn test_avocado_target_unavailable() {
        env::remove_var("AVOCADO_TARGET");

        let mut config = parse_yaml(
            r#"
target_ref: "{{ avocado.target }}"
"#,
        );

        // Should succeed but leave template as-is
        interpolate_config(&mut config, None, None).unwrap();

        assert_eq!(
            config.get("target_ref").unwrap().as_str().unwrap(),
            "{{ avocado.target }}"
        );
    }

    #[test]
    #[serial]
    fn test_nested_interpolation() {
        // This test demonstrates that interpolation happens in multiple passes
        // If one interpolation creates a new template, it will be resolved in the next pass
        env::set_var("TEMPLATE", "{{ config.nested.value }}");

        let mut config = parse_yaml(
            r#"
nested:
  value: "final_value"
reference: "{{ env.TEMPLATE }}"
"#,
        );

        // First iteration resolves env.TEMPLATE to "{{ config.nested.value }}"
        // Second iteration resolves "{{ config.nested.value }}" to "final_value"
        interpolate_config(&mut config, None, None).unwrap();

        // Should be resolved to the final value through multiple passes
        assert_eq!(
            config.get("reference").unwrap().as_str().unwrap(),
            "final_value"
        );

        env::remove_var("TEMPLATE");
    }

    #[test]
    fn test_recursive_resolution() {
        let mut config = parse_yaml(
            r#"
a: "value_a"
b: "{{ config.a }}"
c: "{{ config.b }}"
"#,
        );

        interpolate_config(&mut config, None, None).unwrap();

        assert_eq!(config.get("b").unwrap().as_str().unwrap(), "value_a");
        assert_eq!(config.get("c").unwrap().as_str().unwrap(), "value_a");
    }

    #[test]
    fn test_circular_reference_detection() {
        let mut config = parse_yaml(
            r#"
a: "{{ config.b }}"
b: "{{ config.a }}"
"#,
        );

        // Should error due to circular reference
        let result = interpolate_config(&mut config, None, None);
        assert!(result.is_err());
        let error_msg = result.unwrap_err().to_string();
        assert!(
            error_msg.contains("Circular reference") || error_msg.contains("circular"),
            "Expected circular reference error, got: {error_msg}"
        );
    }

    #[test]
    fn test_direct_self_reference() {
        let mut config = parse_yaml(
            r#"
a: "{{ config.a }}"
"#,
        );

        // Should error immediately on direct self-reference
        let result = interpolate_config(&mut config, None, None);
        assert!(result.is_err());
        let error_msg = result.unwrap_err().to_string();
        eprintln!("Direct self-reference error: {error_msg}");
        assert!(
            error_msg.contains("Circular reference") || error_msg.contains("circular"),
            "Expected circular reference error, got: {error_msg}"
        );
    }

    #[test]
    fn test_indirect_circular_reference() {
        let mut config = parse_yaml(
            r#"
a: "{{ config.b }}"
b: "{{ config.c }}"
c: "{{ config.a }}"
"#,
        );

        // Should error due to indirect circular reference
        let result = interpolate_config(&mut config, None, None);
        assert!(result.is_err());
        let error_msg = result.unwrap_err().to_string();
        assert!(error_msg.contains("Circular reference"));
    }

    #[test]
    fn test_multiple_templates_in_string() {
        env::set_var("VAR1", "hello");
        env::set_var("VAR2", "world");

        let mut config = parse_yaml(
            r#"
message: "{{ env.VAR1 }}-{{ env.VAR2 }}"
"#,
        );

        interpolate_config(&mut config, None, None).unwrap();

        assert_eq!(
            config.get("message").unwrap().as_str().unwrap(),
            "hello-world"
        );

        env::remove_var("VAR1");
        env::remove_var("VAR2");
    }

    #[test]
    fn test_whitespace_handling() {
        env::set_var("TRIMMED", "value");

        let mut config = parse_yaml(
            r#"
key: "{{   env.TRIMMED   }}"
"#,
        );

        interpolate_config(&mut config, None, None).unwrap();

        assert_eq!(config.get("key").unwrap().as_str().unwrap(), "value");

        env::remove_var("TRIMMED");
    }

    #[test]
    fn test_complex_yaml_structures() {
        env::set_var("PKG_VERSION", "1.2.3");

        let mut config = parse_yaml(
            r#"
default_target: "x86_64"
runtimes:
  dev:
    packages:
      pkg1: "{{ env.PKG_VERSION }}"
      pkg2: "{{ config.default_target }}"
    array:
      - "{{ env.PKG_VERSION }}"
      - "static_value"
"#,
        );

        interpolate_config(&mut config, None, None).unwrap();

        let runtime = config.get("runtimes").unwrap();
        let dev = runtime.get("dev").unwrap();
        let deps = dev.get("packages").unwrap();

        assert_eq!(deps.get("pkg1").unwrap().as_str().unwrap(), "1.2.3");
        assert_eq!(deps.get("pkg2").unwrap().as_str().unwrap(), "x86_64");

        let array = dev.get("array").unwrap().as_sequence().unwrap();
        assert_eq!(array[0].as_str().unwrap(), "1.2.3");
        assert_eq!(array[1].as_str().unwrap(), "static_value");

        env::remove_var("PKG_VERSION");
    }

    #[test]
    fn test_number_to_string_conversion() {
        let mut config = parse_yaml(
            r#"
number: 42
boolean: true
reference_num: "{{ config.number }}"
reference_bool: "{{ config.boolean }}"
"#,
        );

        interpolate_config(&mut config, None, None).unwrap();

        assert_eq!(config.get("reference_num").unwrap().as_str().unwrap(), "42");
        assert_eq!(
            config.get("reference_bool").unwrap().as_str().unwrap(),
            "true"
        );
    }

    #[test]
    fn test_invalid_template_syntax() {
        let mut config = parse_yaml(
            r#"
key: "{{ }}"
"#,
        );

        let result = interpolate_config(&mut config, None, None);
        assert!(result.is_err());
    }

    #[test]
    fn test_unknown_context() {
        let mut config = parse_yaml(
            r#"
key: "{{ unknown.value }}"
"#,
        );

        let result = interpolate_config(&mut config, None, None);
        assert!(result.is_err());
        let err = result.unwrap_err();
        let full_error = error_chain_string(&err);
        assert!(
            full_error.contains("Unknown template context"),
            "Expected 'Unknown template context' in error, got: {full_error}"
        );
    }

    #[test]
    fn test_config_distro_interpolation() {
        let mut config = parse_yaml(
            r#"
distro:
  channel: apollo-edge
  version: 0.1.0
sdk:
  image: "docker.io/avocadolinux/sdk:{{ config.distro.channel }}"
  packages:
    avocado-sdk-toolchain: "{{ config.distro.version }}"
"#,
        );

        interpolate_config(&mut config, None, None).unwrap();

        let sdk = config.get("sdk").unwrap();
        assert_eq!(
            sdk.get("image").unwrap().as_str().unwrap(),
            "docker.io/avocadolinux/sdk:apollo-edge"
        );

        let deps = sdk.get("packages").unwrap();
        assert_eq!(
            deps.get("avocado-sdk-toolchain").unwrap().as_str().unwrap(),
            "0.1.0"
        );
    }

    #[test]
    #[serial]
    fn test_key_interpolation() {
        // Test that templates in mapping KEYS are interpolated, not just values
        let mut config = parse_yaml(
            r#"
default_target: qemux86-64
sdk:
  packages:
    packagegroup-rust-cross-canadian-{{ avocado.target }}: "*"
    regular-package: "1.0.0"
"#,
        );

        interpolate_config(&mut config, Some("qemux86-64"), None).unwrap();

        let sdk = config.get("sdk").unwrap();
        let deps = sdk.get("packages").unwrap();

        // The key should be interpolated with the target
        assert!(deps
            .get("packagegroup-rust-cross-canadian-qemux86-64")
            .is_some());
        assert_eq!(
            deps.get("packagegroup-rust-cross-canadian-qemux86-64")
                .unwrap()
                .as_str()
                .unwrap(),
            "*"
        );

        // Regular package should still be there
        assert_eq!(
            deps.get("regular-package").unwrap().as_str().unwrap(),
            "1.0.0"
        );

        // The original template key should NOT exist anymore
        assert!(deps
            .get("packagegroup-rust-cross-canadian-{{ avocado.target }}")
            .is_none());
    }

    #[test]
    #[serial]
    fn test_key_interpolation_with_env() {
        env::set_var("MY_SUFFIX", "custom");

        let mut config = parse_yaml(
            r#"
packages:
  package-{{ env.MY_SUFFIX }}: "1.0.0"
"#,
        );

        interpolate_config(&mut config, None, None).unwrap();

        let deps = config.get("packages").unwrap();
        assert!(deps.get("package-custom").is_some());
        assert_eq!(
            deps.get("package-custom").unwrap().as_str().unwrap(),
            "1.0.0"
        );

        env::remove_var("MY_SUFFIX");
    }

    #[test]
    fn test_key_interpolation_with_config_ref() {
        let mut config = parse_yaml(
            r#"
prefix: myprefix
mapping:
  "{{ config.prefix }}-key": value
"#,
        );

        interpolate_config(&mut config, None, None).unwrap();

        let mapping = config.get("mapping").unwrap();
        assert!(mapping.get("myprefix-key").is_some());
        assert_eq!(
            mapping.get("myprefix-key").unwrap().as_str().unwrap(),
            "value"
        );
    }

    #[test]
    fn test_avocado_distro_version_interpolation() {
        // Create main config with distro values
        let main_config = parse_yaml(
            r#"
distro:
  version: "1.0.0"
  channel: "apollo-edge"
"#,
        );

        // Create context from main config
        let context = AvocadoContext::from_main_config(&main_config, Some("x86_64"), None);

        // Test interpolating an extension config
        let mut ext_config = parse_yaml(
            r#"
packages:
  avocado-runtime: "{{ avocado.distro.version }}"
  avocado-sdk: "{{ avocado.distro.channel }}"
"#,
        );

        interpolate_config_with_context(&mut ext_config, &context).unwrap();

        let packages = ext_config.get("packages").unwrap();
        assert_eq!(
            packages.get("avocado-runtime").unwrap().as_str().unwrap(),
            "1.0.0"
        );
        assert_eq!(
            packages.get("avocado-sdk").unwrap().as_str().unwrap(),
            "apollo-edge"
        );
    }

    #[test]
    fn test_avocado_distro_in_same_config() {
        // When interpolating main config itself, avocado.distro should work
        let mut config = parse_yaml(
            r#"
distro:
  version: "1.0.0"
  channel: "apollo-edge"
sdk:
  image: "docker.io/sdk:{{ avocado.distro.channel }}"
  packages:
    runtime: "{{ avocado.distro.version }}"
"#,
        );

        interpolate_config(&mut config, None, None).unwrap();

        let sdk = config.get("sdk").unwrap();
        assert_eq!(
            sdk.get("image").unwrap().as_str().unwrap(),
            "docker.io/sdk:apollo-edge"
        );

        let packages = sdk.get("packages").unwrap();
        assert_eq!(packages.get("runtime").unwrap().as_str().unwrap(), "1.0.0");
    }

    #[test]
    fn test_avocado_distro_unavailable() {
        // When distro values are not set, template should be left as-is
        let mut config = parse_yaml(
            r#"
reference: "{{ avocado.distro.version }}"
"#,
        );

        // No distro in config, so it should remain unresolved
        interpolate_config(&mut config, None, None).unwrap();

        assert_eq!(
            config.get("reference").unwrap().as_str().unwrap(),
            "{{ avocado.distro.version }}"
        );
    }

    #[test]
    fn test_extension_uses_main_config_distro() {
        // Main config has distro values
        let main_config = parse_yaml(
            r#"
distro:
  version: "2.0.0"
  channel: "stable"
"#,
        );

        let context = AvocadoContext::from_main_config(&main_config, Some("aarch64"), None);

        // Extension config has its OWN distro values, but avocado.distro should use main config
        let mut ext_config = parse_yaml(
            r#"
distro:
  version: "1.0.0"
  channel: "ext-channel"
avocado_version: "{{ avocado.distro.version }}"
config_version: "{{ config.distro.version }}"
"#,
        );

        interpolate_config_with_context(&mut ext_config, &context).unwrap();

        // avocado.distro should use main config values
        assert_eq!(
            ext_config.get("avocado_version").unwrap().as_str().unwrap(),
            "2.0.0"
        );
        // config.distro should use extension's own values
        assert_eq!(
            ext_config.get("config_version").unwrap().as_str().unwrap(),
            "1.0.0"
        );
    }
}
