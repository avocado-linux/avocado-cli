//! Surgical YAML editing for avocado.yaml that preserves comments and formatting.
//!
//! Uses line-level text operations rather than full YAML deserialization/serialization
//! so that user comments, blank lines, and formatting choices are retained.

use anyhow::{Context, Result};
use std::path::Path;

/// Which section of avocado.yaml a package belongs to.
#[derive(Debug, Clone)]
pub enum PackageScope {
    Extension(String),
    Runtime(String),
    Sdk,
}

/// Add one or more packages to the `packages:` block of the given scope in avocado.yaml.
///
/// Each package is inserted as `      <name>: "*"`.  If the package already exists
/// in that block (regardless of version), it is left unchanged.
///
/// Returns the list of packages that were actually added (skipping duplicates).
pub fn add_packages(
    config_path: &Path,
    scope: &PackageScope,
    packages: &[String],
) -> Result<Vec<String>> {
    let content = std::fs::read_to_string(config_path)
        .with_context(|| format!("Failed to read {}", config_path.display()))?;

    let (new_content, added) = add_packages_to_yaml(&content, scope, packages)?;

    if !added.is_empty() {
        std::fs::write(config_path, &new_content)
            .with_context(|| format!("Failed to write {}", config_path.display()))?;
    }

    Ok(added)
}

/// Remove one or more packages from the `packages:` block of the given scope.
///
/// Returns the list of packages that were actually removed.
pub fn remove_packages(
    config_path: &Path,
    scope: &PackageScope,
    packages: &[String],
) -> Result<Vec<String>> {
    let content = std::fs::read_to_string(config_path)
        .with_context(|| format!("Failed to read {}", config_path.display()))?;

    let (new_content, removed) = remove_packages_from_yaml(&content, scope, packages)?;

    if !removed.is_empty() {
        std::fs::write(config_path, &new_content)
            .with_context(|| format!("Failed to write {}", config_path.display()))?;
    }

    Ok(removed)
}

/// Pure-function core: operates on the YAML string, returns (new_content, added_packages).
fn add_packages_to_yaml(
    content: &str,
    scope: &PackageScope,
    packages: &[String],
) -> Result<(String, Vec<String>)> {
    let lines: Vec<&str> = content.lines().collect();

    // Find the `packages:` block inside the target scope section
    let (pkg_block_start, pkg_block_end, pkg_indent) = find_packages_block(&lines, scope)?;

    // Determine which packages already exist in the block
    let existing: std::collections::HashSet<String> = (pkg_block_start..pkg_block_end)
        .filter_map(|i| extract_package_name(lines[i]))
        .collect();

    let to_add: Vec<&String> = packages
        .iter()
        .filter(|p| !existing.contains(p.as_str()))
        .collect();

    if to_add.is_empty() {
        return Ok((content.to_string(), vec![]));
    }

    let mut result_lines: Vec<String> = lines[..pkg_block_end]
        .iter()
        .map(|l| l.to_string())
        .collect();

    let added: Vec<String> = to_add.iter().map(|p| p.to_string()).collect();
    for pkg in &to_add {
        result_lines.push(format!("{pkg_indent}{pkg}: \"*\""));
    }

    for line in &lines[pkg_block_end..] {
        result_lines.push(line.to_string());
    }

    let mut out = result_lines.join("\n");
    if content.ends_with('\n') && !out.ends_with('\n') {
        out.push('\n');
    }

    Ok((out, added))
}

/// Pure-function core: operates on the YAML string, returns (new_content, removed_packages).
fn remove_packages_from_yaml(
    content: &str,
    scope: &PackageScope,
    packages: &[String],
) -> Result<(String, Vec<String>)> {
    let lines: Vec<&str> = content.lines().collect();

    let (pkg_block_start, pkg_block_end, _) = find_packages_block(&lines, scope)?;

    let to_remove: std::collections::HashSet<&str> = packages.iter().map(|s| s.as_str()).collect();

    let mut removed = Vec::new();
    let mut result_lines: Vec<String> = Vec::with_capacity(lines.len());

    for (i, line) in lines.iter().enumerate() {
        if i >= pkg_block_start && i < pkg_block_end {
            if let Some(name) = extract_package_name(line) {
                if to_remove.contains(name.as_str()) {
                    removed.push(name);
                    continue; // skip this line
                }
            }
        }
        result_lines.push(line.to_string());
    }

    let mut out = result_lines.join("\n");
    if content.ends_with('\n') && !out.ends_with('\n') {
        out.push('\n');
    }

    Ok((out, removed))
}

/// Locate the `packages:` block within a scope section.
///
/// Returns `(block_start_line, block_end_line, entry_indent)` where
/// `block_start_line` is the first entry line after `packages:` and
/// `block_end_line` is the first line that is NOT an entry in that block.
fn find_packages_block(lines: &[&str], scope: &PackageScope) -> Result<(usize, usize, String)> {
    // Step 1: find the scope header line
    let scope_line = find_scope_start(lines, scope)?;

    // Step 2: find `packages:` within this scope (at a deeper indent)
    let scope_indent = leading_spaces(lines[scope_line]);

    let mut packages_line = None;
    for (i, line) in lines.iter().enumerate().skip(scope_line + 1) {
        if line.trim().is_empty() || line.trim().starts_with('#') {
            continue;
        }
        let indent = leading_spaces(line);
        if indent <= scope_indent {
            break;
        }
        let trimmed = line.trim();
        if trimmed == "packages:" {
            packages_line = Some(i);
            break;
        }
    }

    let packages_line = packages_line.ok_or_else(|| {
        anyhow::anyhow!(
            "No 'packages:' block found in the {} section",
            scope_label(scope)
        )
    })?;

    // Step 3: find the entries inside the packages block
    let pkg_key_indent = leading_spaces(lines[packages_line]);
    let entry_indent_min = pkg_key_indent + 1;

    let block_start = packages_line + 1;
    let mut block_end = block_start;

    for (i, line) in lines.iter().enumerate().skip(block_start) {
        if line.trim().is_empty() || line.trim().starts_with('#') {
            block_end = i + 1;
            continue;
        }
        let indent = leading_spaces(line);
        if indent < entry_indent_min {
            break;
        }
        block_end = i + 1;
    }

    // Determine the indent used for entries (peek at the first real entry)
    let entry_indent = (block_start..block_end)
        .find_map(|i| {
            let l = lines[i];
            if !l.trim().is_empty() && !l.trim().starts_with('#') {
                Some(" ".repeat(leading_spaces(l)))
            } else {
                None
            }
        })
        .unwrap_or_else(|| " ".repeat(pkg_key_indent + 2));

    Ok((block_start, block_end, entry_indent))
}

/// Find the starting line index of a scope section.
fn find_scope_start(lines: &[&str], scope: &PackageScope) -> Result<usize> {
    match scope {
        PackageScope::Extension(name) => {
            // Look for `extensions:` then `<name>:` nested inside
            let ext_section = find_top_level_key(lines, "extensions")?;
            let ext_indent = leading_spaces(lines[ext_section]);
            for (i, line) in lines.iter().enumerate().skip(ext_section + 1) {
                if line.trim().is_empty() || line.trim().starts_with('#') {
                    continue;
                }
                let indent = leading_spaces(line);
                if indent <= ext_indent {
                    break;
                }
                let trimmed = line.trim();
                if trimmed.starts_with(&format!("{name}:"))
                    || trimmed.starts_with(&format!("\"{name}\":"))
                    || trimmed.starts_with(&format!("'{name}':"))
                {
                    return Ok(i);
                }
            }
            anyhow::bail!("Extension '{name}' not found in avocado.yaml");
        }
        PackageScope::Runtime(name) => {
            let rt_section = find_top_level_key(lines, "runtimes")?;
            let rt_indent = leading_spaces(lines[rt_section]);
            for (i, line) in lines.iter().enumerate().skip(rt_section + 1) {
                if line.trim().is_empty() || line.trim().starts_with('#') {
                    continue;
                }
                let indent = leading_spaces(line);
                if indent <= rt_indent {
                    break;
                }
                let trimmed = line.trim();
                if trimmed.starts_with(&format!("{name}:"))
                    || trimmed.starts_with(&format!("\"{name}\":"))
                    || trimmed.starts_with(&format!("'{name}':"))
                {
                    return Ok(i);
                }
            }
            anyhow::bail!("Runtime '{name}' not found in avocado.yaml");
        }
        PackageScope::Sdk => find_top_level_key(lines, "sdk"),
    }
}

/// Find a top-level YAML key (zero-indent or first occurrence).
fn find_top_level_key(lines: &[&str], key: &str) -> Result<usize> {
    let pattern = format!("{key}:");
    for (i, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.starts_with(&pattern) && leading_spaces(line) == 0 {
            return Ok(i);
        }
    }
    anyhow::bail!("Top-level key '{key}' not found in avocado.yaml");
}

/// Extract the package name from a YAML entry line like `      curl: "*"`
fn extract_package_name(line: &str) -> Option<String> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }
    let colon_pos = trimmed.find(':')?;
    let name = trimmed[..colon_pos].trim();
    if name.is_empty() {
        return None;
    }
    // Strip YAML quoting if present
    let name = name
        .trim_start_matches('"')
        .trim_end_matches('"')
        .trim_start_matches('\'')
        .trim_end_matches('\'');
    Some(name.to_string())
}

fn leading_spaces(line: &str) -> usize {
    line.len() - line.trim_start().len()
}

/// Returns true if a non-blank, non-comment `line` is still part of a YAML
/// sequence block under a key at `list_indent`. A line ends the block when
/// it is a sibling key at `list_indent` (or shallower) that is not itself a
/// `- ` sequence item. YAML permits sequence items at the same indent as
/// their parent key (compact style) as well as deeper indents.
fn line_continues_sequence(line: &str, list_indent: usize) -> bool {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return true;
    }
    let indent = leading_spaces(line);
    if indent > list_indent {
        return true;
    }
    if indent == list_indent && (trimmed.starts_with("- ") || trimmed == "-") {
        return true;
    }
    false
}

/// Ensure avocado-ext-connect and avocado-ext-tunnels are present in avocado.yaml.
///
/// Adds them to the top-level `extensions:` section (as package sources) and to the
/// specified runtime's `extensions:` list. Returns `true` if any changes were made.
pub fn ensure_connect_extensions(config_path: &Path, runtime_name: &str) -> Result<bool> {
    let content = std::fs::read_to_string(config_path)
        .with_context(|| format!("Failed to read {}", config_path.display()))?;

    let (new_content, changed) = ensure_connect_extensions_in_yaml(&content, runtime_name)?;

    if changed {
        std::fs::write(config_path, &new_content)
            .with_context(|| format!("Failed to write {}", config_path.display()))?;
    }

    Ok(changed)
}

/// Pure-function core for ensure_connect_extensions.
fn ensure_connect_extensions_in_yaml(content: &str, runtime_name: &str) -> Result<(String, bool)> {
    let mut result = content.to_string();
    let mut changed = false;

    // Extensions in the order they should appear in the runtime's extensions list.
    // Earlier = higher precedence when merging overlays, so connect-config comes first.
    let connect_exts = [
        "avocado-ext-connect-config",
        "avocado-ext-connect",
        "avocado-ext-tunnels",
    ];

    // Step 1: Add extension definitions under `extensions:` if missing
    for ext_name in &connect_exts {
        if !has_extension_definition(&result, ext_name) {
            if *ext_name == "avocado-ext-connect-config" {
                result = add_confext_extension_definition(&result, ext_name)?;
            } else {
                result = add_extension_definition(&result, ext_name)?;
            }
            changed = true;
        }
    }

    // Step 2: Add to runtime's extensions list if missing.
    // avocado-ext-connect-config must appear before avocado-ext-connect.
    for ext_name in &connect_exts {
        if !has_runtime_extension_entry(&result, runtime_name, ext_name) {
            if *ext_name == "avocado-ext-connect-config" {
                // Insert before avocado-ext-connect if it exists, otherwise append
                result = add_runtime_extension_entry_before(
                    &result,
                    runtime_name,
                    ext_name,
                    "avocado-ext-connect",
                )?;
            } else {
                result = add_runtime_extension_entry(&result, runtime_name, ext_name)?;
            }
            changed = true;
        }
    }

    Ok((result, changed))
}

/// Check if an extension definition exists under the top-level `extensions:` key.
fn has_extension_definition(content: &str, ext_name: &str) -> bool {
    let lines: Vec<&str> = content.lines().collect();
    let ext_section = match find_top_level_key(&lines, "extensions") {
        Ok(idx) => idx,
        Err(_) => return false,
    };
    let ext_indent = leading_spaces(lines[ext_section]);

    for line in lines.iter().skip(ext_section + 1) {
        if line.trim().is_empty() || line.trim().starts_with('#') {
            continue;
        }
        let indent = leading_spaces(line);
        if indent <= ext_indent {
            break;
        }
        let trimmed = line.trim();
        if trimmed.starts_with(&format!("{ext_name}:"))
            || trimmed.starts_with(&format!("\"{ext_name}\":"))
        {
            return true;
        }
    }
    false
}

/// Add a package-source extension definition at the end of the `extensions:` section.
fn add_extension_definition(content: &str, ext_name: &str) -> Result<String> {
    let lines: Vec<&str> = content.lines().collect();
    let ext_section = find_top_level_key(&lines, "extensions")?;
    let ext_indent = leading_spaces(lines[ext_section]);

    // Find the end of the extensions section
    let mut ext_end = ext_section + 1;
    for (i, line) in lines.iter().enumerate().skip(ext_section + 1) {
        if line.trim().is_empty() || line.trim().starts_with('#') {
            ext_end = i + 1;
            continue;
        }
        let indent = leading_spaces(line);
        if indent <= ext_indent {
            break;
        }
        ext_end = i + 1;
    }

    let entry_indent = " ".repeat(ext_indent + 2);
    let sub_indent = " ".repeat(ext_indent + 4);

    let mut result_lines: Vec<String> = lines[..ext_end].iter().map(|l| l.to_string()).collect();

    result_lines.push(String::new());
    result_lines.push(format!("{entry_indent}{ext_name}:"));
    result_lines.push(format!("{sub_indent}source:"));
    result_lines.push(format!("{sub_indent}  type: package"));
    result_lines.push(format!("{sub_indent}  version: \"*\""));

    // Ensure a blank line separates the new extension from the next section
    if let Some(next_line) = lines.get(ext_end) {
        if !next_line.trim().is_empty() {
            result_lines.push(String::new());
        }
    }

    for line in &lines[ext_end..] {
        result_lines.push(line.to_string());
    }

    let mut out = result_lines.join("\n");
    if content.ends_with('\n') && !out.ends_with('\n') {
        out.push('\n');
    }
    Ok(out)
}

/// Add a confext extension definition (types: confext, overlay dir) at the end of the `extensions:` section.
fn add_confext_extension_definition(content: &str, ext_name: &str) -> Result<String> {
    let lines: Vec<&str> = content.lines().collect();
    let ext_section = find_top_level_key(&lines, "extensions")?;
    let ext_indent = leading_spaces(lines[ext_section]);

    // Find the end of the extensions section
    let mut ext_end = ext_section + 1;
    for (i, line) in lines.iter().enumerate().skip(ext_section + 1) {
        if line.trim().is_empty() || line.trim().starts_with('#') {
            ext_end = i + 1;
            continue;
        }
        let indent = leading_spaces(line);
        if indent <= ext_indent {
            break;
        }
        ext_end = i + 1;
    }

    let entry_indent = " ".repeat(ext_indent + 2);
    let sub_indent = " ".repeat(ext_indent + 4);

    let mut result_lines: Vec<String> = lines[..ext_end].iter().map(|l| l.to_string()).collect();

    result_lines.push(String::new());
    result_lines.push(format!("{entry_indent}{ext_name}:"));
    result_lines.push(format!("{sub_indent}types:"));
    result_lines.push(format!("{sub_indent}  - confext"));
    result_lines.push(format!("{sub_indent}version: \"0.1.0\""));
    result_lines.push(format!("{sub_indent}overlay: overlay"));

    // Ensure a blank line separates the new extension from the next section
    if let Some(next_line) = lines.get(ext_end) {
        if !next_line.trim().is_empty() {
            result_lines.push(String::new());
        }
    }

    for line in &lines[ext_end..] {
        result_lines.push(line.to_string());
    }

    let mut out = result_lines.join("\n");
    if content.ends_with('\n') && !out.ends_with('\n') {
        out.push('\n');
    }
    Ok(out)
}

/// Add an extension name to a runtime's `extensions:` list, inserting before a specific entry.
/// If `before` is not found in the list, appends at the end.
fn add_runtime_extension_entry_before(
    content: &str,
    runtime_name: &str,
    ext_name: &str,
    before: &str,
) -> Result<String> {
    let lines: Vec<&str> = content.lines().collect();
    let rt_section = find_top_level_key(&lines, "runtimes")?;
    let rt_indent = leading_spaces(lines[rt_section]);

    // Find the named runtime
    let mut runtime_line = None;
    for (i, line) in lines.iter().enumerate().skip(rt_section + 1) {
        if line.trim().is_empty() || line.trim().starts_with('#') {
            continue;
        }
        let indent = leading_spaces(line);
        if indent <= rt_indent {
            break;
        }
        let trimmed = line.trim();
        if trimmed.starts_with(&format!("{runtime_name}:")) {
            runtime_line = Some(i);
            break;
        }
    }

    let runtime_line = runtime_line
        .ok_or_else(|| anyhow::anyhow!("Runtime '{runtime_name}' not found in avocado.yaml"))?;
    let runtime_indent = leading_spaces(lines[runtime_line]);

    // Find `extensions:` within this runtime
    let mut ext_list_line = None;
    for (i, line) in lines.iter().enumerate().skip(runtime_line + 1) {
        if line.trim().is_empty() || line.trim().starts_with('#') {
            continue;
        }
        let indent = leading_spaces(line);
        if indent <= runtime_indent {
            break;
        }
        if line.trim() == "extensions:" {
            ext_list_line = Some(i);
            break;
        }
    }

    let ext_list_line = ext_list_line.ok_or_else(|| {
        anyhow::anyhow!("No 'extensions:' list found in runtime '{runtime_name}'")
    })?;
    let list_indent = leading_spaces(lines[ext_list_line]);

    // Find the `before` entry and the end of list
    let mut before_line = None;
    let mut list_end = ext_list_line + 1;
    let mut entry_indent = None;
    for (i, line) in lines.iter().enumerate().skip(ext_list_line + 1) {
        if !line_continues_sequence(line, list_indent) {
            break;
        }
        if line.trim().is_empty() || line.trim().starts_with('#') {
            list_end = i + 1;
            continue;
        }
        let indent = leading_spaces(line);
        if entry_indent.is_none() {
            entry_indent = Some(indent);
        }
        let trimmed = line.trim();
        if trimmed == format!("- {before}") && before_line.is_none() {
            before_line = Some(i);
        }
        list_end = i + 1;
    }

    let entry_indent = entry_indent.unwrap_or(list_indent + 2);
    let indent_str = " ".repeat(entry_indent);
    let new_entry = format!("{indent_str}- {ext_name}");

    let insert_at = before_line.unwrap_or(list_end);

    let mut result_lines: Vec<String> = lines[..insert_at].iter().map(|l| l.to_string()).collect();
    result_lines.push(new_entry);
    for line in &lines[insert_at..] {
        result_lines.push(line.to_string());
    }

    let mut out = result_lines.join("\n");
    if content.ends_with('\n') && !out.ends_with('\n') {
        out.push('\n');
    }
    Ok(out)
}

/// Check if a runtime's `extensions:` list already includes the given extension name.
fn has_runtime_extension_entry(content: &str, runtime_name: &str, ext_name: &str) -> bool {
    let lines: Vec<&str> = content.lines().collect();
    let rt_section = match find_top_level_key(&lines, "runtimes") {
        Ok(idx) => idx,
        Err(_) => return false,
    };
    let rt_indent = leading_spaces(lines[rt_section]);

    // Find the named runtime
    let mut runtime_line = None;
    for (i, line) in lines.iter().enumerate().skip(rt_section + 1) {
        if line.trim().is_empty() || line.trim().starts_with('#') {
            continue;
        }
        let indent = leading_spaces(line);
        if indent <= rt_indent {
            break;
        }
        let trimmed = line.trim();
        if trimmed.starts_with(&format!("{runtime_name}:")) {
            runtime_line = Some(i);
            break;
        }
    }

    let runtime_line = match runtime_line {
        Some(l) => l,
        None => return false,
    };
    let runtime_indent = leading_spaces(lines[runtime_line]);

    // Find `extensions:` within this runtime
    let mut ext_list_line = None;
    for (i, line) in lines.iter().enumerate().skip(runtime_line + 1) {
        if line.trim().is_empty() || line.trim().starts_with('#') {
            continue;
        }
        let indent = leading_spaces(line);
        if indent <= runtime_indent {
            break;
        }
        if line.trim() == "extensions:" {
            ext_list_line = Some(i);
            break;
        }
    }

    let ext_list_line = match ext_list_line {
        Some(l) => l,
        None => return false,
    };
    let list_indent = leading_spaces(lines[ext_list_line]);

    // Scan list items (lines starting with `- `)
    for line in lines.iter().skip(ext_list_line + 1) {
        if !line_continues_sequence(line, list_indent) {
            break;
        }
        if line.trim().is_empty() || line.trim().starts_with('#') {
            continue;
        }
        let trimmed = line.trim();
        if trimmed == format!("- {ext_name}") {
            return true;
        }
    }

    false
}

/// Add an extension name to a runtime's `extensions:` list.
fn add_runtime_extension_entry(
    content: &str,
    runtime_name: &str,
    ext_name: &str,
) -> Result<String> {
    let lines: Vec<&str> = content.lines().collect();
    let rt_section = find_top_level_key(&lines, "runtimes")?;
    let rt_indent = leading_spaces(lines[rt_section]);

    // Find the named runtime
    let mut runtime_line = None;
    for (i, line) in lines.iter().enumerate().skip(rt_section + 1) {
        if line.trim().is_empty() || line.trim().starts_with('#') {
            continue;
        }
        let indent = leading_spaces(line);
        if indent <= rt_indent {
            break;
        }
        let trimmed = line.trim();
        if trimmed.starts_with(&format!("{runtime_name}:")) {
            runtime_line = Some(i);
            break;
        }
    }

    let runtime_line = runtime_line
        .ok_or_else(|| anyhow::anyhow!("Runtime '{runtime_name}' not found in avocado.yaml"))?;
    let runtime_indent = leading_spaces(lines[runtime_line]);

    // Find `extensions:` within this runtime
    let mut ext_list_line = None;
    for (i, line) in lines.iter().enumerate().skip(runtime_line + 1) {
        if line.trim().is_empty() || line.trim().starts_with('#') {
            continue;
        }
        let indent = leading_spaces(line);
        if indent <= runtime_indent {
            break;
        }
        if line.trim() == "extensions:" {
            ext_list_line = Some(i);
            break;
        }
    }

    let ext_list_line = ext_list_line.ok_or_else(|| {
        anyhow::anyhow!("No 'extensions:' list found in runtime '{runtime_name}'")
    })?;
    let list_indent = leading_spaces(lines[ext_list_line]);

    // Find end of the extensions list
    let mut list_end = ext_list_line + 1;
    let mut entry_indent = None;
    for (i, line) in lines.iter().enumerate().skip(ext_list_line + 1) {
        if !line_continues_sequence(line, list_indent) {
            break;
        }
        if line.trim().is_empty() || line.trim().starts_with('#') {
            list_end = i + 1;
            continue;
        }
        let indent = leading_spaces(line);
        if entry_indent.is_none() {
            entry_indent = Some(indent);
        }
        list_end = i + 1;
    }

    let entry_indent = entry_indent.unwrap_or(list_indent + 2);
    let indent_str = " ".repeat(entry_indent);

    let mut result_lines: Vec<String> = lines[..list_end].iter().map(|l| l.to_string()).collect();

    result_lines.push(format!("{indent_str}- {ext_name}"));

    for line in &lines[list_end..] {
        result_lines.push(line.to_string());
    }

    let mut out = result_lines.join("\n");
    if content.ends_with('\n') && !out.ends_with('\n') {
        out.push('\n');
    }
    Ok(out)
}

/// Ensure an extension has an `overlay:` field set. If it already has one, return
/// its value. If not, add the field with the given default value and return it.
pub fn ensure_extension_overlay(
    config_path: &Path,
    ext_name: &str,
    default_overlay: &str,
) -> Result<String> {
    let content = std::fs::read_to_string(config_path)
        .with_context(|| format!("Failed to read {}", config_path.display()))?;

    let lines: Vec<&str> = content.lines().collect();
    let ext_section = find_top_level_key(&lines, "extensions")?;
    let ext_indent = leading_spaces(lines[ext_section]);

    // Find the named extension
    let mut ext_line = None;
    for (i, line) in lines.iter().enumerate().skip(ext_section + 1) {
        if line.trim().is_empty() || line.trim().starts_with('#') {
            continue;
        }
        let indent = leading_spaces(line);
        if indent <= ext_indent {
            break;
        }
        let trimmed = line.trim();
        if trimmed.starts_with(&format!("{ext_name}:")) {
            ext_line = Some(i);
            break;
        }
    }

    let ext_line = ext_line
        .ok_or_else(|| anyhow::anyhow!("Extension '{ext_name}' not found in avocado.yaml"))?;
    let ext_def_indent = leading_spaces(lines[ext_line]);

    // Scan the extension's direct children to check for overlay: and find insertion point.
    // Direct children are at ext_def_indent + 2 (the field indent level).
    let field_indent = ext_def_indent + 2;
    let mut last_direct_child_end = ext_line + 1;

    for (i, line) in lines.iter().enumerate().skip(ext_line + 1) {
        if line.trim().is_empty() || line.trim().starts_with('#') {
            continue;
        }
        let indent = leading_spaces(line);
        if indent <= ext_def_indent {
            break; // Left this extension entirely
        }
        if indent == field_indent {
            let trimmed = line.trim();
            if trimmed.starts_with("overlay:") {
                let value = trimmed.trim_start_matches("overlay:").trim();
                let value = value
                    .trim_start_matches('"')
                    .trim_end_matches('"')
                    .trim_start_matches('\'')
                    .trim_end_matches('\'');
                return Ok(value.to_string());
            }
        }
        // Track end of content belonging to this extension (any indent level)
        last_direct_child_end = i + 1;
    }

    // Not found — insert overlay: as a direct child field.
    // Insert right after the last line of content in this extension block.
    let indent_str = " ".repeat(field_indent);
    let insert_at = last_direct_child_end;

    let mut result_lines: Vec<String> = lines[..insert_at].iter().map(|l| l.to_string()).collect();
    result_lines.push(format!("{indent_str}overlay: {default_overlay}"));
    for line in &lines[insert_at..] {
        result_lines.push(line.to_string());
    }

    let mut out = result_lines.join("\n");
    if content.ends_with('\n') && !out.ends_with('\n') {
        out.push('\n');
    }

    std::fs::write(config_path, &out)
        .with_context(|| format!("Failed to write {}", config_path.display()))?;

    Ok(default_overlay.to_string())
}

/// Remove the top-level `connect:` section from avocado.yaml.
///
/// Returns `true` if the section was found and removed.
pub fn remove_connect_fields(config_path: &Path) -> Result<bool> {
    let content = std::fs::read_to_string(config_path)
        .with_context(|| format!("Failed to read {}", config_path.display()))?;

    let (new_content, changed) = remove_connect_fields_in_yaml(&content);

    if changed {
        std::fs::write(config_path, &new_content)
            .with_context(|| format!("Failed to write {}", config_path.display()))?;
    }

    Ok(changed)
}

/// Pure-function core for remove_connect_fields.
fn remove_connect_fields_in_yaml(content: &str) -> (String, bool) {
    let lines: Vec<&str> = content.lines().collect();

    // Find connect: top-level key
    let connect_line = lines.iter().enumerate().find(|(_, line)| {
        let trimmed = line.trim();
        trimmed.starts_with("connect:") && leading_spaces(line) == 0
    });

    let (idx, _) = match connect_line {
        Some(pair) => pair,
        None => return (content.to_string(), false),
    };

    let mut section_end = top_level_block_end(&lines, idx);

    // Indented comments after the last child belong to the block. Blank
    // lines between them go too. A column-0 line ends the scan.
    for (i, line) in lines.iter().enumerate().skip(section_end) {
        if line.trim().is_empty() {
            continue;
        }
        if !line.trim().starts_with('#') || leading_spaces(line) == 0 {
            break;
        }
        section_end = i + 1;
    }

    // Also consume blank lines immediately before connect:
    let mut start = idx;
    while start > 0 && lines[start - 1].trim().is_empty() {
        start -= 1;
    }

    // When connect: is the first key, do not leave a blank first line.
    if start == 0 {
        while section_end < lines.len() && lines[section_end].trim().is_empty() {
            section_end += 1;
        }
    }

    let mut result_lines: Vec<String> = Vec::with_capacity(lines.len());
    for (i, line) in lines.iter().enumerate() {
        if i >= start && i < section_end {
            continue;
        }
        result_lines.push(line.to_string());
    }

    let mut out = result_lines.join("\n");
    if content.ends_with('\n') && !out.ends_with('\n') {
        out.push('\n');
    }

    (out, true)
}

/// Remove the `avocado-ext-connect-config` extension from avocado.yaml.
///
/// Removes the extension definition from the `extensions:` section and
/// the `- avocado-ext-connect-config` entry from the specified runtime's
/// `extensions:` list. Returns `true` if any changes were made.
pub fn remove_connect_config_extension(config_path: &Path, runtime_name: &str) -> Result<bool> {
    let content = std::fs::read_to_string(config_path)
        .with_context(|| format!("Failed to read {}", config_path.display()))?;

    let (new_content, changed) = remove_connect_config_extension_in_yaml(&content, runtime_name)?;

    if changed {
        std::fs::write(config_path, &new_content)
            .with_context(|| format!("Failed to write {}", config_path.display()))?;
    }

    Ok(changed)
}

/// Pure-function core for remove_connect_config_extension.
fn remove_connect_config_extension_in_yaml(
    content: &str,
    runtime_name: &str,
) -> Result<(String, bool)> {
    let mut result = content.to_string();
    let mut changed = false;

    let ext_name = "avocado-ext-connect-config";

    // Step 1: Remove from runtime's extensions list
    if has_runtime_extension_entry(&result, runtime_name, ext_name) {
        result = remove_runtime_extension_entry(&result, runtime_name, ext_name)?;
        changed = true;
    }

    // Step 2: Remove extension definition from extensions: section
    if has_extension_definition(&result, ext_name) {
        result = remove_extension_definition(&result, ext_name)?;
        changed = true;
    }

    Ok((result, changed))
}

/// Remove an extension definition from the top-level `extensions:` section.
fn remove_extension_definition(content: &str, ext_name: &str) -> Result<String> {
    let lines: Vec<&str> = content.lines().collect();
    let ext_section = find_top_level_key(&lines, "extensions")?;
    let ext_indent = leading_spaces(lines[ext_section]);

    // Find the named extension definition
    let mut ext_line = None;
    for (i, line) in lines.iter().enumerate().skip(ext_section + 1) {
        if line.trim().is_empty() || line.trim().starts_with('#') {
            continue;
        }
        let indent = leading_spaces(line);
        if indent <= ext_indent {
            break;
        }
        let trimmed = line.trim();
        if trimmed.starts_with(&format!("{ext_name}:"))
            || trimmed.starts_with(&format!("\"{ext_name}\":"))
        {
            ext_line = Some(i);
            break;
        }
    }

    let ext_line = ext_line
        .ok_or_else(|| anyhow::anyhow!("Extension '{ext_name}' not found in avocado.yaml"))?;
    let ext_def_indent = leading_spaces(lines[ext_line]);

    // The block ends at its last real child line (deeper than the key).
    // Blank lines and comments after it belong to whatever comes next.
    let mut block_end = ext_line + 1;
    for (i, line) in lines.iter().enumerate().skip(ext_line + 1) {
        if line.trim().is_empty() || line.trim().starts_with('#') {
            continue;
        }
        if leading_spaces(line) <= ext_def_indent {
            break;
        }
        block_end = i + 1;
    }

    // Comments indented deeper than the key right after the last child
    // still belong to the block. Blank lines between them go too.
    for (i, line) in lines.iter().enumerate().skip(block_end) {
        if line.trim().is_empty() {
            continue;
        }
        if !line.trim().starts_with('#') || leading_spaces(line) <= ext_def_indent {
            break;
        }
        block_end = i + 1;
    }

    // Consume blank lines before the extension definition
    let mut start = ext_line;
    while start > 0 && lines[start - 1].trim().is_empty() {
        start -= 1;
    }

    // When it is the first extension, do not leave a blank line under
    // `extensions:`.
    if start == ext_section + 1 {
        while block_end < lines.len() && lines[block_end].trim().is_empty() {
            block_end += 1;
        }
    }

    let mut result_lines: Vec<String> = Vec::with_capacity(lines.len());
    for (i, line) in lines.iter().enumerate() {
        if i >= start && i < block_end {
            continue;
        }
        result_lines.push(line.to_string());
    }

    let mut out = result_lines.join("\n");
    if content.ends_with('\n') && !out.ends_with('\n') {
        out.push('\n');
    }
    Ok(out)
}

/// Remove an extension entry from a runtime's `extensions:` list.
fn remove_runtime_extension_entry(
    content: &str,
    runtime_name: &str,
    ext_name: &str,
) -> Result<String> {
    let lines: Vec<&str> = content.lines().collect();
    let rt_section = find_top_level_key(&lines, "runtimes")?;
    let rt_indent = leading_spaces(lines[rt_section]);

    // Find the named runtime
    let mut runtime_line = None;
    for (i, line) in lines.iter().enumerate().skip(rt_section + 1) {
        if line.trim().is_empty() || line.trim().starts_with('#') {
            continue;
        }
        let indent = leading_spaces(line);
        if indent <= rt_indent {
            break;
        }
        let trimmed = line.trim();
        if trimmed.starts_with(&format!("{runtime_name}:")) {
            runtime_line = Some(i);
            break;
        }
    }

    let runtime_line = runtime_line
        .ok_or_else(|| anyhow::anyhow!("Runtime '{runtime_name}' not found in avocado.yaml"))?;
    let runtime_indent = leading_spaces(lines[runtime_line]);

    // Find extensions: list within this runtime
    let mut ext_list_line = None;
    for (i, line) in lines.iter().enumerate().skip(runtime_line + 1) {
        if line.trim().is_empty() || line.trim().starts_with('#') {
            continue;
        }
        let indent = leading_spaces(line);
        if indent <= runtime_indent {
            break;
        }
        if line.trim() == "extensions:" {
            ext_list_line = Some(i);
            break;
        }
    }

    let ext_list_line = ext_list_line.ok_or_else(|| {
        anyhow::anyhow!("No 'extensions:' list found in runtime '{runtime_name}'")
    })?;
    let list_indent = leading_spaces(lines[ext_list_line]);

    // Find and remove the matching entry. Determine the end of the sequence
    // block first so we don't accidentally drop matching tokens that live
    // outside the list (e.g. inside a later extension definition).
    let target = format!("- {ext_name}");
    let mut block_end = ext_list_line + 1;
    for (i, line) in lines.iter().enumerate().skip(ext_list_line + 1) {
        if !line_continues_sequence(line, list_indent) {
            break;
        }
        block_end = i + 1;
    }

    let mut result_lines: Vec<String> = Vec::with_capacity(lines.len());
    for (i, line) in lines.iter().enumerate() {
        if i > ext_list_line && i < block_end && line.trim() == target {
            continue; // skip this entry
        }
        result_lines.push(line.to_string());
    }

    let mut out = result_lines.join("\n");
    if content.ends_with('\n') && !out.ends_with('\n') {
        out.push('\n');
    }
    Ok(out)
}

/// Set connect fields (org, project, server_key) in avocado.yaml.
///
/// If a `connect:` section already exists, updates fields in place.
/// If no `connect:` section exists, appends one at the end of the file.
pub fn set_connect_fields(
    config_path: &Path,
    org: &str,
    project: &str,
    server_key: &str,
) -> Result<()> {
    let content = std::fs::read_to_string(config_path)
        .with_context(|| format!("Failed to read {}", config_path.display()))?;

    let new_content = set_connect_fields_in_yaml(&content, org, project, server_key);

    std::fs::write(config_path, &new_content)
        .with_context(|| format!("Failed to write {}", config_path.display()))?;

    Ok(())
}

fn set_connect_fields_in_yaml(content: &str, org: &str, project: &str, server_key: &str) -> String {
    let lines: Vec<&str> = content.lines().collect();

    // Try to find existing `connect:` top-level key
    let connect_line = lines.iter().enumerate().find(|(_, line)| {
        let trimmed = line.trim();
        trimmed.starts_with("connect:") && leading_spaces(line) == 0
    });

    match connect_line {
        Some((idx, _)) => {
            let block_end = top_level_block_end(&lines, idx);
            let in_scalar = multiline_scalar_lines(&lines);
            let is_comment = |i: usize| is_blank_or_comment(lines[i]) && !in_scalar[i];
            let mut result_lines: Vec<String> = lines.iter().map(|l| l.to_string()).collect();

            // Direct children use the indent of the first real child line.
            let child_indent = (idx + 1..block_end)
                .find(|&i| !is_comment(i))
                .map(|i| leading_spaces(lines[i]))
                .unwrap_or(2);

            let fields = [
                ("org", org),
                ("project", project),
                ("server_key", server_key),
            ];
            let mut found = [false; 3];
            let mut dropped = vec![false; lines.len()];
            // Set while the lines are part of the value of a replaced field.
            let mut in_replaced_value = false;

            for i in idx + 1..block_end {
                let line = lines[i];
                if is_comment(i) {
                    continue;
                }
                if in_scalar[i] || leading_spaces(line) > child_indent {
                    // A deeper line or a line inside a multi-line scalar
                    // continues the value of the field above it. The new value
                    // replaces it.
                    dropped[i] = in_replaced_value;
                    continue;
                }
                in_replaced_value = false;
                if leading_spaces(line) != child_indent {
                    continue;
                }
                let Some(key) = extract_package_name(line) else {
                    continue;
                };
                if let Some(pos) = fields.iter().position(|(name, _)| *name == key) {
                    result_lines[i] = replace_yaml_value(line, fields[pos].1);
                    found[pos] = true;
                    in_replaced_value = true;
                }
            }

            // Add missing fields after the last real child line of the block.
            let insert_at = (idx + 1..block_end)
                .rev()
                .find(|&i| !is_comment(i))
                .map_or(idx + 1, |i| i + 1);
            let indent = " ".repeat(child_indent);
            let missing: Vec<String> = fields
                .iter()
                .zip(found)
                .filter(|(_, found)| !found)
                .map(|((name, value), _)| format!("{indent}{name}: {value}"))
                .collect();
            dropped.splice(insert_at..insert_at, vec![false; missing.len()]);
            result_lines.splice(insert_at..insert_at, missing);
            let result_lines: Vec<String> = result_lines
                .into_iter()
                .zip(dropped)
                .filter(|(_, dropped)| !dropped)
                .map(|(line, _)| line)
                .collect();

            let mut out = result_lines.join("\n");
            if content.ends_with('\n') && !out.ends_with('\n') {
                out.push('\n');
            }
            out
        }
        None => {
            // No connect: section — append one
            let mut out = content.to_string();
            if !out.ends_with('\n') {
                out.push('\n');
            }
            out.push_str(&format!(
                "\nconnect:\n  org: {org}\n  project: {project}\n  server_key: {server_key}\n"
            ));
            out
        }
    }
}

fn is_blank_or_comment(line: &str) -> bool {
    let trimmed = line.trim();
    trimmed.is_empty() || trimmed.starts_with('#')
}

/// Mark the lines that continue a multi-line scalar value.
///
/// A line that starts with `#` inside a block scalar (`key: |` or `key: >`)
/// or inside a quoted value that spans lines is data, not a comment. A blank
/// line is data in a keep (`|+` or `>+`) block scalar, where trailing blank
/// lines are part of the value. Clip and strip drop trailing blank lines, and
/// a blank line between data lines stays inside the value either way. The
/// returned vector has one entry per line and is true for such lines.
fn multiline_scalar_lines(lines: &[&str]) -> Vec<bool> {
    let mut in_scalar = vec![false; lines.len()];
    let mut i = 0;
    while i < lines.len() {
        let line = lines[i];
        i += 1;
        let Some(value) = scalar_value(line) else {
            continue;
        };
        if is_block_scalar_header(value) {
            let indent = leading_spaces(line);
            let keep = value.split(" #").next().unwrap_or("").contains('+');
            while i < lines.len()
                && (lines[i].trim().is_empty() || leading_spaces(lines[i]) > indent)
            {
                in_scalar[i] = keep || !lines[i].trim().is_empty();
                i += 1;
            }
        } else if let Some(quote @ ('"' | '\'')) = value.chars().next() {
            let mut open = !quote_closes(&value[1..], quote);
            // A continuation line of a quoted value is always indented, so a
            // line at column 0 ends the value even if no quote closed it.
            while open && i < lines.len() && !is_top_level_line(lines[i]) {
                in_scalar[i] = !lines[i].trim().is_empty();
                open = !quote_closes(lines[i], quote);
                i += 1;
            }
        }
    }
    in_scalar
}

fn is_top_level_line(line: &str) -> bool {
    !line.trim().is_empty() && leading_spaces(line) == 0
}

/// Return the value part of a `key: value` or `- value` line, if any.
///
/// The value comes after any anchor (`&anchor`) or tag (`!tag`), without an
/// inline comment.
fn scalar_value(line: &str) -> Option<&str> {
    let code = without_inline_comment(line.trim());
    if code.is_empty() {
        return None;
    }
    if let Some(item) = code.strip_prefix("- ") {
        if !item.contains(": ") && !item.ends_with(':') {
            return Some(skip_properties(item.trim()));
        }
    }
    let pos = code.find(": ")?;
    Some(skip_properties(code[pos + 2..].trim()))
}

/// Return `text` without an inline comment.
///
/// A comment starts at a `#` at the start of `text` or after whitespace,
/// outside a quoted scalar. A quote opens a scalar only at the start of a
/// token, so a quote inside a comment or a plain value opens nothing. A
/// quoted scalar that does not close on this line hides any later `#`.
fn without_inline_comment(text: &str) -> &str {
    let mut quote: Option<char> = None;
    let mut prev = ' ';
    let mut chars = text.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        match quote {
            Some('"') if c == '\\' => {
                chars.next();
            }
            Some(q) if c == q => {
                if q == '\'' && matches!(chars.peek(), Some((_, '\''))) {
                    chars.next();
                } else {
                    quote = None;
                }
            }
            Some(_) => {}
            None if c == '#' && prev.is_whitespace() => return text[..i].trim_end(),
            None if (c == '"' || c == '\'') && prev.is_whitespace() => quote = Some(c),
            None => {}
        }
        prev = c;
    }
    text
}

/// Skip the anchor (`&anchor`) and tag (`!tag`) in front of a value.
fn skip_properties(mut value: &str) -> &str {
    while value.starts_with(['&', '!']) {
        value = value
            .find(char::is_whitespace)
            .map_or("", |end| value[end..].trim_start());
    }
    value
}

/// True for a block scalar header such as `|`, `>-` or `|2 # comment`.
fn is_block_scalar_header(value: &str) -> bool {
    let header = without_inline_comment(value);
    let mut chars = header.chars();
    matches!(chars.next(), Some('|' | '>'))
        && chars.all(|c| c.is_ascii_digit() || c == '+' || c == '-')
}

/// True if `text` holds the closing `quote` of a quoted scalar.
///
/// Inside double quotes a backslash escapes the next character. Inside
/// single quotes two quotes in a row stand for one quote.
fn quote_closes(text: &str, quote: char) -> bool {
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if quote == '"' && c == '\\' {
            chars.next();
        } else if c == quote {
            if quote == '\'' && chars.peek() == Some(&'\'') {
                chars.next();
            } else {
                return true;
            }
        }
    }
    false
}

/// Return the index one past the last child line of the top-level block that
/// starts at `idx`.
///
/// The block ends before the next non-comment line at indent 0. Blank lines
/// and comments after the last real child line are not part of the block, so
/// a section header comment before the next top-level key stays with that key.
/// A blank line that is scalar data belongs to the block.
fn top_level_block_end(lines: &[&str], idx: usize) -> usize {
    let in_scalar = multiline_scalar_lines(lines);
    let mut end = idx + 1;
    for (i, line) in lines.iter().enumerate().skip(idx + 1) {
        if in_scalar[i] {
            end = i + 1;
            continue;
        }
        if is_blank_or_comment(line) {
            continue;
        }
        if leading_spaces(line) == 0 {
            break;
        }
        end = i + 1;
    }
    end
}

/// Replace the value of a `key: value` line with `value`.
///
/// Keeps the key, the indent, any anchor (`&anchor`) or tag (`!tag`) before
/// the old value, the quote style of the old value and any inline comment.
fn replace_yaml_value(line: &str, value: &str) -> String {
    let colon = line.find(':').unwrap_or(line.len());
    let (prefix, rest) = line.split_at(colon + 1);
    let mut old = rest.trim_start();

    // An alias elsewhere can refer to the anchor, so it stays with the key.
    let mut properties = String::new();
    while old.starts_with(['&', '!']) {
        let end = old.find(char::is_whitespace).unwrap_or(old.len());
        properties.push_str(&old[..end]);
        properties.push(' ');
        old = old[end..].trim_start();
    }

    // Find an inline comment: a `#` after whitespace, outside quotes.
    let mut quote: Option<char> = None;
    let mut comment_start = old.len();
    let mut prev = ' ';
    for (i, c) in old.char_indices() {
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => {}
            None if i == 0 && (c == '"' || c == '\'') => quote = Some(c),
            None if c == '#' && prev.is_whitespace() => {
                comment_start = i;
                break;
            }
            None => {}
        }
        prev = c;
    }
    let old_value = old[..comment_start].trim_end();
    let gap = &old[old_value.len()..comment_start];
    let comment = &old[comment_start..];
    let gap = if gap.is_empty() && !comment.is_empty() {
        " "
    } else {
        gap
    };

    let new_value = match old_value.chars().next() {
        Some(q @ ('"' | '\'')) => format!("{q}{value}{q}"),
        _ => value.to_string(),
    };
    format!("{prefix} {properties}{new_value}{gap}{comment}")
}

fn scope_label(scope: &PackageScope) -> String {
    match scope {
        PackageScope::Extension(name) => format!("extension '{name}'"),
        PackageScope::Runtime(name) => format!("runtime '{name}'"),
        PackageScope::Sdk => "SDK".to_string(),
    }
}

/// Rewrite `extensions.<ext_name>.version` in an avocado.yaml document to a
/// concrete, resolved `version`, preserving the rest of the file verbatim —
/// comments and every other templated value stay intact.
///
/// This is the package-time resolution of a "required field": the in-source
/// program extensions declare `version: '{{ env.AVOCADO_EXT_VERSION }}'` so the
/// packaged version tracks Cargo.toml, but that template only resolves while the
/// env var is set. Baking the resolved value makes the published config
/// self-contained while leaving other templates (e.g. `{{ avocado.target }}`)
/// for the consumer to resolve at their build time.
///
/// A deliberate line-scoped edit rather than a serde round-trip: round-tripping
/// would drop comments and could re-quote/normalize the surviving template
/// strings.
///
/// Matching mirrors [`super::find_ext_in_mapping`] — the extension key is
/// matched directly *and* via `{{ avocado.target }}` interpolation, so a
/// template-keyed extension (e.g. `avocado-bsp-{{ avocado.target }}`) resolves
/// the same way the merged config that produced `version` did. The resolved
/// value is baked into:
///   - the extension's direct-child `version:` (inserted if absent — e.g. when
///     the merged version originated from a `target-<name>:` override block), and
///   - any `version:` that is a direct child of a `target-*:` / `kernel-*:`
///     override sub-block of the extension (so a surviving template there can't
///     interpolate to `''` downstream).
///
/// A `version:` nested deeper (e.g. under `packages:`) is left untouched.
///
/// Errors only if the extension block itself can't be located, which means the
/// raw text doesn't match the merged config the caller already resolved against.
pub fn bake_extension_version(
    text: &str,
    ext_name: &str,
    target: &str,
    version: &str,
) -> Result<String> {
    use crate::utils::interpolation::interpolate_name;

    let lines: Vec<&str> = text.lines().collect();
    let extensions_idx = find_top_level_key(&lines, "extensions").with_context(|| {
        format!("could not locate `extensions:` block while baking version for '{ext_name}'")
    })?;

    // Does a top-level `extensions:` child key name `ext_name`, directly or
    // after `{{ avocado.target }}` interpolation? (Same rule as find_ext_in_mapping.)
    let key_matches = |key: &str| -> bool {
        key == ext_name || (key.contains("{{") && interpolate_name(key, target) == ext_name)
    };

    let mut out: Vec<String> = lines.iter().map(|l| l.to_string()).collect();

    // Walk the extension block. Indents: 0 = top level, `ext_indent` = the
    // matched extension key, `child_indent` = its direct children, and a
    // `target-*`/`kernel-*` direct child opens an override sub-block whose own
    // direct children we also bake.
    let mut ext_key_idx: Option<usize> = None;
    let mut ext_indent = 0usize;
    let mut child_indent: Option<usize> = None;
    let mut baked_direct = false;
    let mut in_extensions = false;
    let mut in_override = false; // current direct child is a target-/kernel- block
    let mut override_child_indent: Option<usize> = None;

    for (i, line) in lines.iter().enumerate() {
        let trimmed = line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = leading_spaces(line);

        // Before we've matched the extension, just track whether we're inside
        // `extensions:` and look for the matching key at any depth-1 child.
        if ext_key_idx.is_none() {
            if indent == 0 {
                in_extensions = i == extensions_idx;
                continue;
            }
            if in_extensions {
                if let Some(key) = extract_package_name(line) {
                    if key_matches(&key) {
                        ext_key_idx = Some(i);
                        ext_indent = indent;
                    }
                }
            }
            continue;
        }

        // We're past the matched extension key. The block ends at the first
        // line indented at or above the extension key itself.
        if indent <= ext_indent {
            break;
        }

        let ci = *child_indent.get_or_insert(indent);
        let key = extract_package_name(line);

        if indent == ci {
            // Direct child of the extension.
            in_override = key
                .as_deref()
                .is_some_and(|k| k.starts_with("target-") || k.starts_with("kernel-"));
            override_child_indent = None;
            if key.as_deref() == Some("version") {
                out[i] = format!("{}version: '{version}'", " ".repeat(indent));
                baked_direct = true;
            }
        } else if in_override {
            // Inside a target-/kernel- override block; bake only its direct
            // `version:` child (not anything nested deeper, e.g. its packages).
            let oci = *override_child_indent.get_or_insert(indent);
            if indent == oci && key.as_deref() == Some("version") {
                out[i] = format!("{}version: '{version}'", " ".repeat(indent));
            }
        }
        // Any other line (deeper non-override nesting, e.g. packages.*.version)
        // is left exactly as-is.
    }

    let ext_key_idx = ext_key_idx.with_context(|| {
        format!("could not locate extension '{ext_name}' in the packaged avocado.yaml")
    })?;

    // No direct-child `version:` existed (e.g. the merged version came solely
    // from a `target-<name>:` block). Insert a concrete one so the published
    // config always carries a base version instead of relying on an override.
    if !baked_direct {
        let indent = child_indent.unwrap_or(ext_indent + 2);
        out.insert(
            ext_key_idx + 1,
            format!("{}version: '{version}'", " ".repeat(indent)),
        );
    }

    let mut result = out.join("\n");
    if text.ends_with('\n') {
        result.push('\n');
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The provider form and the bake are mutually exclusive by design, but if
    /// they ever did meet, the line-scoped rewriter would replace the `version:`
    /// line and strand its `file:`/`key:` children as orphaned mapping entries.
    /// `ext package` guards against this by skipping the bake entirely when the
    /// extension resolved through a provider; this test documents why.
    #[test]
    fn test_bake_extension_version_would_corrupt_a_provider_block() {
        let src = "extensions:\n  \
  my-ext:\n    \
    version:\n      \
      file: Cargo.toml\n      \
      key: package.version\n    \
    release: r0\n";
        let out = bake_extension_version(src, "my-ext", "qemux86-64", "1.2.3").unwrap();
        // The scalar lands, but `file:`/`key:` are left behind — hence the guard.
        assert!(out.contains("version: '1.2.3'"));
        assert!(
            out.contains("file: Cargo.toml"),
            "expected the orphaned provider keys this guard exists to avoid:\n{out}"
        );
    }

    #[test]
    fn test_bake_extension_version_replaces_only_version_keeps_other_templates() {
        let src = "supported_targets: '*'\n\
extensions:\n  \
  avocado-ext-cli:\n    \
    # tracks Cargo.toml at package time\n    \
    version: '{{ env.AVOCADO_EXT_VERSION }}'\n    \
    release: r0\n    \
    sdk:\n      \
      packages:\n        \
        packagegroup-rust-cross-canadian-avocado-{{ avocado.target }}: '*'\n\
sdk:\n  \
  image: docker.io/avocadolinux/sdk:{{ env.AVOCADO_DISTRO_RELEASE }}\n";

        let out = bake_extension_version(src, "avocado-ext-cli", "qemux86-64", "1.2.3").unwrap();

        // The version field is resolved...
        assert!(out.contains("    version: '1.2.3'"));
        assert!(!out.contains("AVOCADO_EXT_VERSION"));
        // ...the explanatory comment is preserved...
        assert!(out.contains("# tracks Cargo.toml at package time"));
        // ...and every other template is left for the consumer to resolve.
        assert!(out.contains("packagegroup-rust-cross-canadian-avocado-{{ avocado.target }}"));
        assert!(out.contains("docker.io/avocadolinux/sdk:{{ env.AVOCADO_DISTRO_RELEASE }}"));
        assert!(out.ends_with('\n'));
    }

    #[test]
    fn test_bake_extension_version_ignores_nested_version_keys() {
        // A `version:` nested under packages must NOT be mistaken for the field.
        let src = "extensions:\n  \
  my-ext:\n    \
    packages:\n      \
      some-dep:\n        \
        version: '9.9.9'\n    \
    version: '{{ env.AVOCADO_EXT_VERSION }}'\n";

        let out = bake_extension_version(src, "my-ext", "qemux86-64", "0.4.0").unwrap();
        assert!(out.contains("        version: '9.9.9'")); // nested untouched
        assert!(out.contains("    version: '0.4.0'")); // direct child baked
    }

    #[test]
    fn test_bake_extension_version_only_named_extension() {
        let src = "extensions:\n  \
  ext-a:\n    \
    version: '{{ env.AVOCADO_EXT_VERSION }}'\n  \
  ext-b:\n    \
    version: '{{ env.AVOCADO_EXT_VERSION }}'\n";

        let out = bake_extension_version(src, "ext-b", "qemux86-64", "2.0.0").unwrap();
        // ext-a's template is preserved; only ext-b is baked.
        let a_idx = out.find("ext-a:").unwrap();
        let b_idx = out.find("ext-b:").unwrap();
        assert!(out[a_idx..b_idx].contains("'{{ env.AVOCADO_EXT_VERSION }}'"));
        assert!(out[b_idx..].contains("version: '2.0.0'"));
        assert!(!out[b_idx..].contains("AVOCADO_EXT_VERSION"));
    }

    #[test]
    fn test_bake_extension_version_errors_when_extension_absent() {
        let src = "extensions:\n  other-ext:\n    version: '1.0.0'\n";
        let err = bake_extension_version(src, "my-ext", "qemux86-64", "1.0.0").unwrap_err();
        assert!(err.to_string().contains("locate extension 'my-ext'"));
    }

    #[test]
    fn test_bake_extension_version_matches_template_keyed_extension() {
        // The on-disk key is a `{{ avocado.target }}` template; the resolved
        // extension name is what `ext package` operates on. Literal comparison
        // would never match and would have hard-failed before.
        let src = "extensions:\n  \
  avocado-bsp-{{ avocado.target }}:\n    \
    version: '{{ env.AVOCADO_EXT_VERSION }}'\n    \
    release: r0\n";

        let out = bake_extension_version(src, "avocado-bsp-raspberrypi5", "raspberrypi5", "3.1.4")
            .unwrap();
        // The template key itself is preserved; only its version is baked.
        assert!(out.contains("avocado-bsp-{{ avocado.target }}:"));
        assert!(out.contains("    version: '3.1.4'"));
        assert!(!out.contains("AVOCADO_EXT_VERSION"));
    }

    #[test]
    fn test_bake_extension_version_inserts_when_only_in_target_block() {
        // The merged version originated from a `target-<name>:` override and
        // there is no direct-child `version:`. We bake the override's version
        // AND insert a concrete base version so the published config is
        // self-contained for every target.
        let src = "extensions:\n  \
  my-ext:\n    \
    release: r0\n    \
    target-imx8mp:\n      \
      version: '{{ env.AVOCADO_EXT_VERSION }}'\n";

        let out = bake_extension_version(src, "my-ext", "imx8mp", "1.5.0").unwrap();
        // Override-block template is resolved...
        assert!(out.contains("      version: '1.5.0'"));
        // ...and a base version is inserted as a direct child.
        let ext_idx = out.find("my-ext:").unwrap();
        let target_idx = out.find("target-imx8mp:").unwrap();
        assert!(out[ext_idx..target_idx].contains("    version: '1.5.0'"));
        assert!(!out.contains("AVOCADO_EXT_VERSION"));
    }

    #[test]
    fn test_bake_extension_version_bakes_base_and_target_block() {
        // Both a base template and a target-block template exist: bake both so
        // neither survives to interpolate to '' downstream (the half-bake case).
        let src = "extensions:\n  \
  my-ext:\n    \
    version: '{{ env.AVOCADO_EXT_VERSION }}'\n    \
    target-imx8mp:\n      \
      version: '{{ env.AVOCADO_EXT_VERSION }}'\n";

        let out = bake_extension_version(src, "my-ext", "imx8mp", "2.2.2").unwrap();
        assert!(!out.contains("AVOCADO_EXT_VERSION"));
        assert!(out.contains("    version: '2.2.2'")); // base
        assert!(out.contains("      version: '2.2.2'")); // target block
    }

    const SAMPLE_CONFIG: &str = r#"default_target: "qemux86-64"

distro:
  channel: apollo-edge
  version: 0.1.0

runtimes:
  dev:
    extensions:
      - app
      - config
    packages:
      avocado-runtime: "0.1.0"

extensions:
  # Application extension
  app:
    types:
      - sysext
      - confext
    version: "0.2.0"

    # Install additional application dependencies
    packages:
      curl: "*"
      iperf3: "*"

  config:
    types:
      - confext
    version: "0.2.0"

sdk:
  image: "docker.io/avocadolinux/sdk:apollo-edge"

  packages:
    avocado-sdk-toolchain: "0.1.0"
"#;

    #[test]
    fn test_add_package_to_extension() {
        let (result, added) = add_packages_to_yaml(
            SAMPLE_CONFIG,
            &PackageScope::Extension("app".to_string()),
            &["wget".to_string()],
        )
        .unwrap();

        assert_eq!(added, vec!["wget"]);
        assert!(result.contains("wget: \"*\""));
        // Original packages still present
        assert!(result.contains("curl: \"*\""));
        assert!(result.contains("iperf3: \"*\""));
        // Comments preserved
        assert!(result.contains("# Application extension"));
        assert!(result.contains("# Install additional application dependencies"));
    }

    #[test]
    fn test_add_duplicate_package_is_noop() {
        let (result, added) = add_packages_to_yaml(
            SAMPLE_CONFIG,
            &PackageScope::Extension("app".to_string()),
            &["curl".to_string()],
        )
        .unwrap();

        assert!(added.is_empty());
        assert_eq!(result, SAMPLE_CONFIG);
    }

    #[test]
    fn test_add_package_to_runtime() {
        let (result, added) = add_packages_to_yaml(
            SAMPLE_CONFIG,
            &PackageScope::Runtime("dev".to_string()),
            &["kernel-tools".to_string()],
        )
        .unwrap();

        assert_eq!(added, vec!["kernel-tools"]);
        assert!(result.contains("kernel-tools: \"*\""));
        assert!(result.contains("avocado-runtime: \"0.1.0\""));
    }

    #[test]
    fn test_add_package_to_sdk() {
        let (result, added) =
            add_packages_to_yaml(SAMPLE_CONFIG, &PackageScope::Sdk, &["gcc".to_string()]).unwrap();

        assert_eq!(added, vec!["gcc"]);
        assert!(result.contains("gcc: \"*\""));
        assert!(result.contains("avocado-sdk-toolchain: \"0.1.0\""));
    }

    #[test]
    fn test_add_multiple_packages() {
        let (result, added) = add_packages_to_yaml(
            SAMPLE_CONFIG,
            &PackageScope::Extension("app".to_string()),
            &["wget".to_string(), "nginx".to_string(), "curl".to_string()],
        )
        .unwrap();

        // curl already exists so only wget and nginx added
        assert_eq!(added, vec!["wget", "nginx"]);
        assert!(result.contains("wget: \"*\""));
        assert!(result.contains("nginx: \"*\""));
    }

    #[test]
    fn test_remove_package_from_extension() {
        let (result, removed) = remove_packages_from_yaml(
            SAMPLE_CONFIG,
            &PackageScope::Extension("app".to_string()),
            &["iperf3".to_string()],
        )
        .unwrap();

        assert_eq!(removed, vec!["iperf3"]);
        assert!(!result.contains("iperf3"));
        assert!(result.contains("curl: \"*\""));
    }

    #[test]
    fn test_remove_nonexistent_package() {
        let (result, removed) = remove_packages_from_yaml(
            SAMPLE_CONFIG,
            &PackageScope::Extension("app".to_string()),
            &["nonexistent".to_string()],
        )
        .unwrap();

        assert!(removed.is_empty());
        assert_eq!(result, SAMPLE_CONFIG);
    }

    #[test]
    fn test_remove_package_from_runtime() {
        let (result, removed) = remove_packages_from_yaml(
            SAMPLE_CONFIG,
            &PackageScope::Runtime("dev".to_string()),
            &["avocado-runtime".to_string()],
        )
        .unwrap();

        assert_eq!(removed, vec!["avocado-runtime"]);
        assert!(!result.contains("avocado-runtime"));
    }

    #[test]
    fn test_remove_preserves_comments() {
        let (result, _) = remove_packages_from_yaml(
            SAMPLE_CONFIG,
            &PackageScope::Extension("app".to_string()),
            &["iperf3".to_string()],
        )
        .unwrap();

        assert!(result.contains("# Application extension"));
        assert!(result.contains("# Install additional application dependencies"));
    }

    #[test]
    fn test_extension_not_found() {
        let result = add_packages_to_yaml(
            SAMPLE_CONFIG,
            &PackageScope::Extension("nonexistent".to_string()),
            &["curl".to_string()],
        );

        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("Extension 'nonexistent' not found"));
    }

    #[test]
    fn test_trailing_newline_preserved() {
        let (result, _) = add_packages_to_yaml(
            SAMPLE_CONFIG,
            &PackageScope::Extension("app".to_string()),
            &["wget".to_string()],
        )
        .unwrap();

        assert!(result.ends_with('\n'));
    }

    #[test]
    fn test_roundtrip_add_then_remove() {
        let (after_add, added) = add_packages_to_yaml(
            SAMPLE_CONFIG,
            &PackageScope::Extension("app".to_string()),
            &["wget".to_string()],
        )
        .unwrap();
        assert_eq!(added, vec!["wget"]);

        let (after_remove, removed) = remove_packages_from_yaml(
            &after_add,
            &PackageScope::Extension("app".to_string()),
            &["wget".to_string()],
        )
        .unwrap();
        assert_eq!(removed, vec!["wget"]);

        // Should be back to original
        assert_eq!(after_remove, SAMPLE_CONFIG);
    }

    #[test]
    fn test_extract_package_name_variants() {
        assert_eq!(
            extract_package_name("      curl: \"*\""),
            Some("curl".to_string())
        );
        assert_eq!(
            extract_package_name("    avocado-runtime: \"0.1.0\""),
            Some("avocado-runtime".to_string())
        );
        assert_eq!(extract_package_name("  # a comment"), None);
        assert_eq!(extract_package_name(""), None);
        assert_eq!(extract_package_name("   "), None);
    }

    #[test]
    fn test_ensure_connect_extensions_adds_missing() {
        let config = r#"runtimes:
  dev:
    extensions:
      - app
      - config
    packages:
      avocado-runtime: '*'

extensions:
  app:
    types:
      - sysext
    version: "0.1.0"
"#;
        let (result, changed) = ensure_connect_extensions_in_yaml(config, "dev").unwrap();
        assert!(changed);
        assert!(result.contains("avocado-ext-connect-config:"));
        assert!(result.contains("avocado-ext-connect:"));
        assert!(result.contains("avocado-ext-tunnels:"));
        assert!(result.contains("      - avocado-ext-connect-config"));
        assert!(result.contains("      - avocado-ext-connect"));
        assert!(result.contains("      - avocado-ext-tunnels"));
        // avocado-ext-connect-config must appear before avocado-ext-connect in runtime list
        let config_pos = result.find("      - avocado-ext-connect-config").unwrap();
        let connect_pos = result.find("      - avocado-ext-connect\n").unwrap();
        assert!(
            config_pos < connect_pos,
            "avocado-ext-connect-config must precede avocado-ext-connect in runtime extensions"
        );
        // Original entries preserved
        assert!(result.contains("      - app"));
        assert!(result.contains("      - config"));
    }

    #[test]
    fn test_ensure_connect_extensions_already_present() {
        let config = r#"runtimes:
  dev:
    extensions:
      - app
      - avocado-ext-connect-config
      - avocado-ext-connect
      - avocado-ext-tunnels
    packages:
      avocado-runtime: '*'

extensions:
  app:
    types:
      - sysext
    version: "0.1.0"

  avocado-ext-connect-config:
    types:
      - confext
    version: "0.1.0"
    overlay: overlay

  avocado-ext-connect:
    source:
      type: package
      version: "*"

  avocado-ext-tunnels:
    source:
      type: package
      version: "*"
"#;
        let (result, changed) = ensure_connect_extensions_in_yaml(config, "dev").unwrap();
        assert!(!changed);
        assert_eq!(result, config);
    }

    #[test]
    fn test_ensure_connect_extensions_partial() {
        // Only connect is present, config and tunnels are missing
        let config = r#"runtimes:
  dev:
    extensions:
      - app
      - avocado-ext-connect
    packages:
      avocado-runtime: '*'

extensions:
  app:
    types:
      - sysext
    version: "0.1.0"

  avocado-ext-connect:
    source:
      type: package
      version: "*"
"#;
        let (result, changed) = ensure_connect_extensions_in_yaml(config, "dev").unwrap();
        assert!(changed);
        // Config and tunnels should be added
        assert!(result.contains("avocado-ext-connect-config:"));
        assert!(result.contains("avocado-ext-tunnels:"));
        assert!(result.contains("      - avocado-ext-connect-config"));
        assert!(result.contains("      - avocado-ext-tunnels"));
        // avocado-ext-connect-config must appear before avocado-ext-connect in runtime list
        let config_pos = result.find("      - avocado-ext-connect-config").unwrap();
        let connect_pos = result.find("      - avocado-ext-connect\n").unwrap();
        assert!(
            config_pos < connect_pos,
            "avocado-ext-connect-config must precede avocado-ext-connect in runtime extensions"
        );
        // Connect should still be there
        assert!(result.contains("avocado-ext-connect:"));
    }

    #[test]
    fn test_ensure_connect_extensions_compact_indent_runtime_list() {
        // Compact-style sequence: items at the same indent as the `extensions:` key.
        // This is what the shell-heartbeat reference scaffold emits as of avocado 0.40.0.
        // Regression: previously the inserter hard-coded 6-space indent,
        // producing unparseable mixed-indent YAML.
        let config = r#"runtimes:
  dev:
    extensions:
    - avocado-ext-dev
    - avocado-ext-sshd-dev
    - app
    packages:
      avocado-runtime: '*'

extensions:
  avocado-ext-dev:
    source:
      type: package
      version: '*'
  avocado-ext-sshd-dev:
    source:
      type: package
      version: '*'
  app:
    types:
    - sysext
    version: "0.1.0"
"#;
        let (result, changed) = ensure_connect_extensions_in_yaml(config, "dev").unwrap();
        assert!(changed);

        // Newly added runtime entries must match the existing 4-space indent
        // (the same indent as the `extensions:` key), not the previously
        // hard-coded 6-space level.
        assert!(result.contains("    - avocado-ext-connect-config\n"));
        assert!(result.contains("    - avocado-ext-connect\n"));
        assert!(result.contains("    - avocado-ext-tunnels\n"));
        assert!(
            !result.contains("      - avocado-ext-connect"),
            "must not emit 6-space indent when existing items are at 4-space:\n{result}"
        );

        // Result must remain valid YAML — round-trip through a real parser.
        let _: serde_yaml::Value = serde_yaml::from_str(&result)
            .unwrap_or_else(|e| panic!("connect init produced unparseable YAML: {e}\n{result}"));

        // Ordering: connect-config precedes connect (precedence on overlay merge).
        let cfg_pos = result.find("- avocado-ext-connect-config").unwrap();
        let conn_pos = result.find("- avocado-ext-connect\n").unwrap();
        assert!(cfg_pos < conn_pos);

        // Original entries preserved.
        assert!(result.contains("    - avocado-ext-dev"));
        assert!(result.contains("    - avocado-ext-sshd-dev"));
    }

    #[test]
    fn test_has_runtime_extension_entry_compact_indent() {
        let config = r#"runtimes:
  dev:
    extensions:
    - avocado-ext-dev
    - avocado-ext-connect
    packages:
      avocado-runtime: '*'
"#;
        assert!(has_runtime_extension_entry(
            config,
            "dev",
            "avocado-ext-connect"
        ));
        assert!(has_runtime_extension_entry(
            config,
            "dev",
            "avocado-ext-dev"
        ));
        assert!(!has_runtime_extension_entry(
            config,
            "dev",
            "avocado-ext-tunnels"
        ));
    }

    #[test]
    fn test_remove_connect_config_extension_compact_indent() {
        let config = r#"runtimes:
  dev:
    extensions:
    - avocado-ext-dev
    - avocado-ext-connect-config
    - avocado-ext-connect
    - avocado-ext-tunnels
    packages:
      avocado-runtime: '*'

extensions:
  avocado-ext-dev:
    source:
      type: package
      version: '*'

  avocado-ext-connect-config:
    types:
    - confext
    version: "0.1.0"
    overlay: overlay

  avocado-ext-connect:
    source:
      type: package
      version: "*"

  avocado-ext-tunnels:
    source:
      type: package
      version: "*"
"#;
        let (result, changed) = remove_connect_config_extension_in_yaml(config, "dev").unwrap();
        assert!(changed);
        assert!(!result.contains("avocado-ext-connect-config"));
        assert!(result.contains("- avocado-ext-connect\n"));
        assert!(result.contains("- avocado-ext-tunnels\n"));
        assert!(result.contains("- avocado-ext-dev\n"));
        let _: serde_yaml::Value = serde_yaml::from_str(&result).unwrap();
    }

    #[test]
    fn test_ensure_extension_overlay_existing() {
        let config = r#"extensions:
  avocado-ext-connect-config:
    types:
      - confext
    version: "0.1.0"
    overlay: my-overlay
"#;
        let tmp = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(tmp.path(), config).unwrap();
        let result =
            ensure_extension_overlay(tmp.path(), "avocado-ext-connect-config", "overlay").unwrap();
        assert_eq!(result, "my-overlay");
        // File should not be modified
        let after = std::fs::read_to_string(tmp.path()).unwrap();
        assert_eq!(after, config);
    }

    #[test]
    fn test_ensure_extension_overlay_adds_missing() {
        let config = r#"extensions:
  avocado-ext-connect-config:
    types:
      - confext
    version: "0.1.0"
"#;
        let tmp = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(tmp.path(), config).unwrap();
        let result =
            ensure_extension_overlay(tmp.path(), "avocado-ext-connect-config", "overlay").unwrap();
        assert_eq!(result, "overlay");
        // File should now contain overlay:
        let after = std::fs::read_to_string(tmp.path()).unwrap();
        assert!(after.contains("overlay: overlay"));
    }

    #[test]
    fn test_remove_connect_fields_present() {
        let config = r#"sdk:
  image: docker.io/avocadolinux/sdk:latest

connect:
  org: 00000000-0000-7000-8000-000000000001
  project: 00000000-0000-7000-8000-000000000002
  server_key: 0000000000000000000000000000000000000000000000000000000000000abc
"#;
        let (result, changed) = remove_connect_fields_in_yaml(config);
        assert!(changed);
        assert!(!result.contains("connect:"));
        assert!(!result.contains("server_key"));
        assert!(result.contains("sdk:"));
    }

    #[test]
    fn test_remove_connect_fields_absent() {
        let config = r#"sdk:
  image: docker.io/avocadolinux/sdk:latest
"#;
        let (result, changed) = remove_connect_fields_in_yaml(config);
        assert!(!changed);
        assert_eq!(result, config);
    }

    #[test]
    fn test_remove_connect_fields_at_end_of_file() {
        let config = r#"runtimes:
  dev:
    packages:
      avocado-runtime: '*'

connect:
  org: abc
  project: def
  server_key: ghi
"#;
        let (result, changed) = remove_connect_fields_in_yaml(config);
        assert!(changed);
        assert!(!result.contains("connect:"));
        assert!(result.contains("runtimes:"));
        // Should not have excessive trailing whitespace
        assert!(!result.ends_with("\n\n\n"));
    }

    #[test]
    fn test_remove_connect_fields_keeps_comment_header_after_block() {
        let config = r#"sdk:
  image: docker.io/avocadolinux/sdk:latest

connect:
  org: abc
  # The project for this device fleet.
  project: def
  server_key: ghi

##
## Runtimes
##
runtimes:
  dev: {}
"#;
        let (result, changed) = remove_connect_fields_in_yaml(config);
        assert!(changed);
        assert_eq!(
            result,
            r#"sdk:
  image: docker.io/avocadolinux/sdk:latest

##
## Runtimes
##
runtimes:
  dev: {}
"#
        );
    }

    /// Mirrors the reporter's file: a comment inside the block and a
    /// column-0 section header after it.
    const CONNECT_WITH_COMMENTS: &str = r#"sdk:
  image: docker.io/avocadolinux/sdk:latest

connect:
  org: 00000000-0000-7000-8000-000000000001
  # The project and server key come from Avocado Connect.
  # Run `avocado connect init` to refresh them.
  #
  # Keep these values in sync with the fleet in Connect.
  # Do not edit them by hand.
  project: 00000000-0000-7000-8000-000000000002
  server_key: 0000000000000000000000000000000000000000000000000000000000000abc

##
## Runtimes
##
runtimes:
  dev:
    extensions:
      - app
"#;

    #[test]
    fn test_set_connect_fields_same_values_leaves_file_unchanged() {
        let result = set_connect_fields_in_yaml(
            CONNECT_WITH_COMMENTS,
            "00000000-0000-7000-8000-000000000001",
            "00000000-0000-7000-8000-000000000002",
            "0000000000000000000000000000000000000000000000000000000000000abc",
        );
        assert_eq!(result, CONNECT_WITH_COMMENTS);
    }

    #[test]
    fn test_set_connect_fields_new_values_keeps_comments() {
        let result = set_connect_fields_in_yaml(CONNECT_WITH_COMMENTS, "o2", "p2", "k2");
        let expected = CONNECT_WITH_COMMENTS
            .replace("org: 00000000-0000-7000-8000-000000000001", "org: o2")
            .replace(
                "project: 00000000-0000-7000-8000-000000000002",
                "project: p2",
            )
            .replace(
                "server_key: 0000000000000000000000000000000000000000000000000000000000000abc",
                "server_key: k2",
            );
        assert_eq!(result, expected);
    }

    #[test]
    fn test_set_connect_fields_keeps_indent_and_unknown_keys() {
        let config = r#"connect:
    org: old-org
    api_url: https://api.example.com
    project: old-project
    server_key: old-key
"#;
        let result = set_connect_fields_in_yaml(config, "o", "p", "k");
        assert_eq!(
            result,
            r#"connect:
    org: o
    api_url: https://api.example.com
    project: p
    server_key: k
"#
        );
    }

    #[test]
    fn test_set_connect_fields_adds_missing_keys_after_last_child() {
        let config = r#"connect:
  org: old-org
  # trailing comment in the block

# column-0 comment
runtimes:
  dev: {}
"#;
        let result = set_connect_fields_in_yaml(config, "o", "p", "k");
        assert_eq!(
            result,
            r#"connect:
  org: o
  project: p
  server_key: k
  # trailing comment in the block

# column-0 comment
runtimes:
  dev: {}
"#
        );
    }

    #[test]
    fn test_set_connect_fields_empty_block() {
        let config = "connect:\nruntimes:\n  dev: {}\n";
        let result = set_connect_fields_in_yaml(config, "o", "p", "k");
        assert_eq!(
            result,
            "connect:\n  org: o\n  project: p\n  server_key: k\nruntimes:\n  dev: {}\n"
        );
    }

    #[test]
    fn test_set_connect_fields_keeps_inline_comment_and_quotes() {
        let config = r#"connect:
  org: "old-org"  # staging org
  project: 'old-project'
  server_key: it's-old # from Connect
"#;
        let result = set_connect_fields_in_yaml(config, "o", "p", "k");
        assert_eq!(
            result,
            r#"connect:
  org: "o"  # staging org
  project: 'p'
  server_key: k # from Connect
"#
        );
    }

    #[test]
    fn test_set_connect_fields_ignores_nested_keys() {
        let config = r#"connect:
  org: old-org
  extra:
    org: nested
  project: old-project
  server_key: old-key
"#;
        let result = set_connect_fields_in_yaml(config, "o", "p", "k");
        assert!(result.contains("  org: o\n"));
        assert!(result.contains("    org: nested\n"));
    }

    #[test]
    fn test_set_connect_fields_appends_block_when_absent() {
        let config = "sdk:\n  image: x\n";
        let result = set_connect_fields_in_yaml(config, "o", "p", "k");
        assert_eq!(
            result,
            "sdk:\n  image: x\n\nconnect:\n  org: o\n  project: p\n  server_key: k\n"
        );
    }

    #[test]
    fn test_set_connect_fields_empty_value_with_comment() {
        let config = "connect:\n  org: # fill in\n  project:\n  server_key: k\n";
        let result = set_connect_fields_in_yaml(config, "o", "p", "k");
        assert_eq!(
            result,
            "connect:\n  org: o # fill in\n  project: p\n  server_key: k\n"
        );
    }

    #[test]
    fn test_set_connect_fields_replaces_value_on_next_lines() {
        let config = r#"connect:
  org:
    old-org
  # project comment
  project: old-project
  server_key: >
    old-key-part-1
    # key comment
    old-key-part-2
  extra:
    org: nested
"#;
        let result = set_connect_fields_in_yaml(config, "o", "p", "k");
        assert_eq!(
            result,
            r#"connect:
  org: o
  # project comment
  project: p
  server_key: k
  extra:
    org: nested
"#
        );
    }

    #[test]
    fn test_set_connect_fields_keeps_hash_lines_in_block_scalar() {
        let config = "connect:\n  extra: |\n    # retained data\nruntimes: {}\n";
        let result = set_connect_fields_in_yaml(config, "o", "p", "k");
        assert_eq!(
            result,
            "connect:\n  extra: |\n    # retained data\n  org: o\n  project: p\n  server_key: k\nruntimes: {}\n"
        );
        let parsed: serde_yaml::Value = serde_yaml::from_str(&result).unwrap();
        assert_eq!(
            parsed["connect"]["extra"].as_str(),
            Some("# retained data\n")
        );
    }

    #[test]
    fn test_set_connect_fields_keeps_hash_line_in_quoted_value() {
        let config = "connect:\n  extra: \"first\n    # last\"\nruntimes: {}\n";
        let result = set_connect_fields_in_yaml(config, "o", "p", "k");
        assert_eq!(
            result,
            "connect:\n  extra: \"first\n    # last\"\n  org: o\n  project: p\n  server_key: k\nruntimes: {}\n"
        );
        let parsed: serde_yaml::Value = serde_yaml::from_str(&result).unwrap();
        assert_eq!(parsed["connect"]["extra"].as_str(), Some("first # last"));
        assert_eq!(parsed["connect"]["org"].as_str(), Some("o"));
    }

    #[test]
    fn test_set_connect_fields_skips_key_like_lines_in_quoted_value() {
        let config = "connect:\n  extra: \"first\n  org: data\"\n  project: old\nruntimes: {}\n";
        let result = set_connect_fields_in_yaml(config, "o", "p", "k");
        assert_eq!(
            result,
            "connect:\n  extra: \"first\n  org: data\"\n  project: p\n  org: o\n  server_key: k\nruntimes: {}\n"
        );
        let parsed: serde_yaml::Value = serde_yaml::from_str(&result).unwrap();
        assert_eq!(parsed["connect"]["extra"].as_str(), Some("first org: data"));
        assert_eq!(parsed["connect"]["org"].as_str(), Some("o"));
    }

    #[test]
    fn test_set_connect_fields_keeps_trailing_blank_lines_of_keep_block_scalar() {
        let config = "connect:\n  extra: |+\n    payload\n\nruntimes: {}\n";
        let result = set_connect_fields_in_yaml(config, "o", "p", "k");
        assert_eq!(
            result,
            "connect:\n  extra: |+\n    payload\n\n  org: o\n  project: p\n  server_key: k\nruntimes: {}\n"
        );
        let parsed: serde_yaml::Value = serde_yaml::from_str(&result).unwrap();
        assert_eq!(parsed["connect"]["extra"].as_str(), Some("payload\n\n"));
        assert_eq!(parsed["connect"]["org"].as_str(), Some("o"));
    }

    #[test]
    fn test_set_connect_fields_keeps_anchor_and_tag() {
        let config = "connect:\n  org: &org_id old-org\n  project: !!str old-project\n  server_key: &key \"old # key\" # note\n  extra: *org_id\n";
        let result = set_connect_fields_in_yaml(config, "o", "p", "k");
        assert_eq!(
            result,
            "connect:\n  org: &org_id o\n  project: !!str p\n  server_key: &key \"k\" # note\n  extra: *org_id\n"
        );
        let parsed: serde_yaml::Value = serde_yaml::from_str(&result).unwrap();
        assert_eq!(parsed["connect"]["extra"].as_str(), Some("o"));
        assert_eq!(parsed["connect"]["server_key"].as_str(), Some("k"));
    }

    #[test]
    fn test_multiline_scalar_lines() {
        let lines = [
            "a: |-",
            "  # data",
            "",
            "  more",
            "# comment",
            "b: 'it''s",
            "  # data'",
            "c: \"x\\\"",
            "  # data\"",
            "d: plain",
            "  # comment",
            "e: |+",
            "  kept",
            "",
            "f: x",
        ];
        assert_eq!(
            multiline_scalar_lines(&lines),
            [
                false, true, false, true, false, false, true, false, true, false, false, false,
                true, true, false
            ]
        );
    }

    #[test]
    fn test_multiline_scalar_lines_ignores_quote_in_inline_comment() {
        let lines = [
            "a:",
            "  - app # alias: \"app-v2",
            "b: x",
            "c: \"open",
            "d: y",
        ];
        assert_eq!(
            multiline_scalar_lines(&lines),
            [false, false, false, false, false]
        );
    }

    #[test]
    fn test_multiline_scalar_lines_block_scalar_with_anchor_or_tag() {
        let lines = [
            "a: &c |",
            "  echo \"Status: \"$S",
            "b: !!str >-",
            "  # data",
            "c: x",
        ];
        assert_eq!(
            multiline_scalar_lines(&lines),
            [false, true, false, true, false]
        );
    }

    const QUOTE_IN_COMMENT: &str = "extensions:\n  app:\n    packages:\n      - app # alias: \"app-v2\n\nconnect:\n  org: a\n  project: b\n  server_key: c\n\nruntimes:\n  dev: {}\n";
    const ANCHORED_BLOCK_SCALAR: &str = "sdk:\n  compile: &c |\n    echo \"Status: \"$S\n\nconnect:\n  org: a\n  project: b\n  server_key: c\n\nruntimes:\n  dev: {}\n";

    #[test]
    fn test_remove_connect_fields_quote_in_inline_comment_above() {
        let (result, changed) = remove_connect_fields_in_yaml(QUOTE_IN_COMMENT);
        assert!(changed);
        assert_eq!(
            result,
            "extensions:\n  app:\n    packages:\n      - app # alias: \"app-v2\n\nruntimes:\n  dev: {}\n"
        );
        let parsed: serde_yaml::Value = serde_yaml::from_str(&result).unwrap();
        assert!(parsed["runtimes"]["dev"].is_mapping());
    }

    #[test]
    fn test_remove_connect_fields_anchored_block_scalar_above() {
        let (result, changed) = remove_connect_fields_in_yaml(ANCHORED_BLOCK_SCALAR);
        assert!(changed);
        assert_eq!(
            result,
            "sdk:\n  compile: &c |\n    echo \"Status: \"$S\n\nruntimes:\n  dev: {}\n"
        );
        let parsed: serde_yaml::Value = serde_yaml::from_str(&result).unwrap();
        assert!(parsed["runtimes"]["dev"].is_mapping());
    }

    #[test]
    fn test_set_connect_fields_quote_in_inline_comment_above() {
        let result = set_connect_fields_in_yaml(QUOTE_IN_COMMENT, "o", "p", "k");
        assert_eq!(
            result,
            QUOTE_IN_COMMENT
                .replace("org: a", "org: o")
                .replace("project: b", "project: p")
                .replace("server_key: c", "server_key: k")
        );
    }

    #[test]
    fn test_set_connect_fields_anchored_block_scalar_above() {
        let result = set_connect_fields_in_yaml(ANCHORED_BLOCK_SCALAR, "o", "p", "k");
        assert_eq!(
            result,
            ANCHORED_BLOCK_SCALAR
                .replace("org: a", "org: o")
                .replace("project: b", "project: p")
                .replace("server_key: c", "server_key: k")
        );
    }

    #[test]
    fn test_set_connect_fields_replaces_block_scalar_with_anchor_or_tag() {
        let config = "connect:\n  org: a\n  server_key: &k |\n    # data line\n    abc\n  project: !!str >-\n    old\nruntimes: {}\n";
        let result = set_connect_fields_in_yaml(config, "o", "p", "k2");
        assert_eq!(
            result,
            "connect:\n  org: o\n  server_key: &k k2\n  project: !!str p\nruntimes: {}\n"
        );
        let parsed: serde_yaml::Value = serde_yaml::from_str(&result).unwrap();
        assert_eq!(parsed["connect"]["server_key"].as_str(), Some("k2"));
    }

    #[test]
    fn test_remove_connect_fields_removes_trailing_indented_comment() {
        let config =
            "sdk:\n  image: x\n\nconnect:\n  org: a\n  # old\n\n# header\nruntimes:\n  dev: {}\n";
        let (result, changed) = remove_connect_fields_in_yaml(config);
        assert!(changed);
        assert_eq!(
            result,
            "sdk:\n  image: x\n\n# header\nruntimes:\n  dev: {}\n"
        );
    }

    #[test]
    fn test_remove_connect_fields_first_key_leaves_no_leading_blank_line() {
        let config = "connect:\n  org: a\n  # old\n\nsdk:\n  image: x\n";
        let (result, changed) = remove_connect_fields_in_yaml(config);
        assert!(changed);
        assert_eq!(result, "sdk:\n  image: x\n");
    }

    #[test]
    fn test_remove_connect_config_extension() {
        let config = r#"runtimes:
  dev:
    extensions:
      - avocado-ext-dev
      - avocado-ext-connect-config
      - avocado-ext-connect
      - avocado-ext-tunnels
    packages:
      avocado-runtime: '*'

extensions:
  avocado-ext-dev:
    source:
      type: package
      version: '*'

  avocado-ext-connect-config:
    types:
      - confext
    version: "0.1.0"
    overlay: overlay

  avocado-ext-connect:
    source:
      type: package
      version: "*"

  avocado-ext-tunnels:
    source:
      type: package
      version: "*"
"#;
        let (result, changed) = remove_connect_config_extension_in_yaml(config, "dev").unwrap();
        assert!(changed);
        // Extension definition removed
        assert!(!result.contains("avocado-ext-connect-config"));
        // Other extensions preserved
        assert!(result.contains("avocado-ext-connect:"));
        assert!(result.contains("avocado-ext-tunnels:"));
        assert!(result.contains("avocado-ext-dev:"));
        // Runtime list entry removed
        assert!(!result.contains("- avocado-ext-connect-config"));
        assert!(result.contains("- avocado-ext-connect"));
        assert!(result.contains("- avocado-ext-tunnels"));
    }

    #[test]
    fn test_remove_connect_config_extension_not_present() {
        let config = r#"runtimes:
  dev:
    extensions:
      - avocado-ext-dev
      - avocado-ext-connect
      - avocado-ext-tunnels
    packages:
      avocado-runtime: '*'

extensions:
  avocado-ext-dev:
    source:
      type: package
      version: '*'

  avocado-ext-connect:
    source:
      type: package
      version: "*"

  avocado-ext-tunnels:
    source:
      type: package
      version: "*"
"#;
        let (result, changed) = remove_connect_config_extension_in_yaml(config, "dev").unwrap();
        assert!(!changed);
        assert_eq!(result, config);
    }

    #[test]
    fn test_remove_connect_config_extension_keeps_comment_above_next_extension() {
        let config = r#"extensions:
  app:
    packages:
      hello: '*'
  avocado-ext-connect-config:
    types:
    - confext
    version: "0.1.0"
    overlay: overlay

  # Sensor support
  sensors:
    packages:
      i2c-tools: '*'

runtimes:
  dev:
    extensions:
      - app
      - avocado-ext-connect-config
      - sensors
"#;
        let expected = r#"extensions:
  app:
    packages:
      hello: '*'

  # Sensor support
  sensors:
    packages:
      i2c-tools: '*'

runtimes:
  dev:
    extensions:
      - app
      - sensors
"#;
        let (result, changed) = remove_connect_config_extension_in_yaml(config, "dev").unwrap();
        assert!(changed);
        assert_eq!(result, expected);
        serde_yaml::from_str::<serde_yaml::Value>(&result).unwrap();
    }

    #[test]
    fn test_remove_connect_config_extension_keeps_header_after_last_extension() {
        let config = r#"extensions:
  app:
    packages:
      hello: '*'

  avocado-ext-connect-config:
    types:
    - confext
    version: "0.1.0"
    overlay: overlay
    # old overlay: overlay-v0

##
## Runtimes
##
runtimes:
  dev:
    extensions:
      - app
      - avocado-ext-connect-config
"#;
        let expected = r#"extensions:
  app:
    packages:
      hello: '*'

##
## Runtimes
##
runtimes:
  dev:
    extensions:
      - app
"#;
        let (result, changed) = remove_connect_config_extension_in_yaml(config, "dev").unwrap();
        assert!(changed);
        assert_eq!(result, expected);
        serde_yaml::from_str::<serde_yaml::Value>(&result).unwrap();
    }

    #[test]
    fn test_remove_connect_config_extension_first_leaves_no_blank_under_section() {
        let config = r#"extensions:
  avocado-ext-connect-config:
    types:
    - confext
    overlay: overlay

  # Application
  app:
    packages:
      hello: '*'
"#;
        let expected = r#"extensions:
  # Application
  app:
    packages:
      hello: '*'
"#;
        let result = remove_extension_definition(config, "avocado-ext-connect-config").unwrap();
        assert_eq!(result, expected);
    }
}
