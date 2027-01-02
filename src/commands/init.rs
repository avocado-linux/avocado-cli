use anyhow::{Context, Result};
use std::collections::HashMap;
use std::fs;
use std::include_str;
#[cfg(unix)]
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};

use crate::utils::output_format::{
    emit_json_event, is_json_output_active, JsonOutputGuard, OutputFormat,
};

const GITHUB_API_BASE: &str = "https://api.github.com";
const REPO_OWNER: &str = "avocado-linux";
const REPO_NAME: &str = "references";
const REPO_BRANCH: &str = "main";
const SYMLINK_MODE: &str = "120000";

/// GitHub API response structure for directory contents
#[derive(serde::Deserialize, Debug)]
struct GitHubContent {
    path: String,
    #[serde(rename = "type")]
    item_type: String,
    download_url: Option<String>,
    /// The SHA of the content (for files, dirs, and submodules)
    sha: Option<String>,
    /// For submodules: the git URL of the submodule repository (may not always be present)
    submodule_git_url: Option<String>,
    /// The size of the file (submodules have size 0)
    size: Option<u64>,
    /// The git URL - for submodules this points to the submodule repo's tree
    git_url: Option<String>,
}

impl GitHubContent {
    /// GitHub lists a link to a directory as `symlink` and a link to a file as `file`.
    fn mode<'a>(&self, modes: &'a HashMap<String, String>, path: &str) -> Option<&'a str> {
        if self.is_listed_as_symlink() {
            return Some(SYMLINK_MODE);
        }
        modes.get(path).map(String::as_str)
    }

    fn is_listed_as_symlink(&self) -> bool {
        self.item_type == "symlink"
    }

    fn download_url_for_mode(&self, mode: Option<&str>) -> Result<Option<&str>> {
        if mode == Some(SYMLINK_MODE) {
            return self
                .download_url
                .as_deref()
                .map(Some)
                .with_context(|| format!("Missing download URL for symlink '{}'", self.path));
        }
        Ok(self
            .download_url
            .as_deref()
            .filter(|_| self.item_type == "file"))
    }
}

/// GitHub Git Trees API response structure
#[derive(serde::Deserialize, Debug)]
struct GitHubTree {
    tree: Vec<GitHubTreeEntry>,
}

/// Individual entry in a Git tree
#[derive(serde::Deserialize, Debug)]
struct GitHubTreeEntry {
    path: String,
    /// The file mode (e.g., "100644" for regular file, "100755" for executable)
    mode: String,
    #[serde(rename = "type")]
    entry_type: String,
}

/// Command to initialize a new Avocado project with configuration files.
///
/// This command creates a new `avocado.yaml` configuration file in the specified
/// directory with default settings for the Avocado build system.
pub struct InitCommand {
    /// Target architecture (e.g., "qemux86-64")
    target: Option<String>,
    /// Directory to initialize (defaults to current directory)
    directory: Option<String>,
    /// Reference example to download from the references repository
    reference: Option<String>,
    /// Branch to fetch reference from (defaults to "main")
    reference_branch: Option<String>,
    /// Specific commit SHA to fetch reference from
    reference_commit: Option<String>,
    /// Repository to fetch reference from (format: "owner/repo", defaults to "avocado-linux/references")
    reference_repo: Option<String>,
    /// Project name. When set, the project is created at
    /// `<directory>/<name>/` rather than `<directory>/`.
    name: Option<String>,
    /// Output format (human prose vs NDJSON for the desktop app).
    output: OutputFormat,
    /// Omit the default remote extensions from the generated template.
    minimal: bool,
}

impl InitCommand {
    /// Creates a new InitCommand instance.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        target: Option<String>,
        directory: Option<String>,
        reference: Option<String>,
        reference_branch: Option<String>,
        reference_commit: Option<String>,
        reference_repo: Option<String>,
        name: Option<String>,
        output: OutputFormat,
    ) -> Self {
        Self {
            target,
            directory,
            reference,
            reference_branch,
            reference_commit,
            reference_repo,
            name,
            output,
            minimal: false,
        }
    }

    /// Generate a template without the three default remote extensions
    /// (`avocado-ext-dev`, `avocado-ext-sshd-dev`, the board BSP), so the
    /// project builds from a feed that does not carry them. Only affects
    /// the template path; a `--reference` download is left untouched.
    pub fn with_minimal(mut self, minimal: bool) -> Self {
        self.minimal = minimal;
        self
    }

    /// Resolve the on-disk destination directory. When `--name` is
    /// supplied the project lives at `<directory>/<name>/`; otherwise
    /// it lives at `<directory>/` to preserve the long-standing
    /// behavior of callers that don't yet pass `--name`.
    fn destination(&self) -> PathBuf {
        let base = self.directory.as_deref().unwrap_or(".");
        match &self.name {
            Some(n) if !n.is_empty() => Path::new(base).join(n),
            _ => PathBuf::from(base),
        }
    }

    /// Print a human-readable status message OR emit a JSON info event,
    /// depending on the configured output mode. The desktop app
    /// surfaces the JSON form in its events log; humans see prose.
    fn emit_info(&self, message: impl AsRef<str>) {
        let message = message.as_ref();
        if self.output.is_json() {
            emit_json_event(&serde_json::json!({
                "event": "info",
                "message": message,
            }));
        } else {
            println!("{message}");
        }
    }

    /// Detects the system architecture and returns the appropriate default target.
    ///
    /// # Returns
    /// * `"qemux86-64"` for x86_64 systems
    /// * `"qemuarm64"` for aarch64 systems
    /// * `"qemux86-64"` as fallback for unknown architectures
    pub fn get_default_target() -> &'static str {
        match std::env::consts::ARCH {
            "x86_64" => "qemux86-64",
            "aarch64" => "qemuarm64",
            _ => "qemux86-64", // fallback to x86_64 for unknown architectures
        }
    }

    /// Returns the repository owner from reference_repo or the default.
    fn get_repo_owner(&self) -> &str {
        self.reference_repo
            .as_ref()
            .and_then(|repo| repo.split('/').next())
            .unwrap_or(REPO_OWNER)
    }

    /// Returns the repository name from reference_repo or the default.
    fn get_repo_name(&self) -> &str {
        self.reference_repo
            .as_ref()
            .and_then(|repo| repo.split('/').nth(1))
            .unwrap_or(REPO_NAME)
    }

    /// Returns the git ref (commit, branch, or default branch) for API requests.
    fn get_git_ref(&self) -> &str {
        if let Some(commit) = &self.reference_commit {
            commit.as_str()
        } else if let Some(branch) = &self.reference_branch {
            branch.as_str()
        } else {
            REPO_BRANCH
        }
    }

    /// Returns the display string for the reference source (for error messages).
    fn get_reference_source(&self) -> String {
        let owner = self.get_repo_owner();
        let name = self.get_repo_name();
        let git_ref = self.get_git_ref();
        format!("{owner}/{name}/{git_ref}")
    }

    /// Loads the configuration template for the specified target.
    ///
    /// # Arguments
    /// * `target` - The target architecture string
    ///
    /// # Returns
    /// * The configuration template content as a string
    fn load_config_template(target: &str, minimal: bool) -> String {
        // All targets start from the default config template.
        // To add target-specific config additions in the future, create a YAML file at
        // configs/additions/<target>.yaml and add an include_str! match arm here.
        let default_template = include_str!("../../configs/default.yaml");
        let template = if minimal {
            Self::strip_remote_extensions(default_template)
        } else {
            default_template.to_string()
        };
        template.replace("{target}", target)
    }

    /// Removes the runtime references and definitions of the default
    /// remote extensions. Exact-block removal: a template edit that
    /// breaks a block fails `minimal_output_is_valid`.
    fn strip_remote_extensions(template: &str) -> String {
        const BLOCKS: [&str; 4] = [
            "      - avocado-ext-dev\n      - avocado-ext-sshd-dev\n      - avocado-bsp-{{ avocado.target.board }}\n",
            "  avocado-ext-dev:\n    source:\n      type: package\n      version: \"*\"\n\n",
            "  avocado-ext-sshd-dev:\n    source:\n      type: package\n      version: \"*\"\n\n",
            "  avocado-bsp-{{ avocado.target.board }}:\n    source:\n      type: package\n      version: \"*\"\n\n",
        ];
        BLOCKS
            .iter()
            .fold(template.to_string(), |acc, block| acc.replace(block, ""))
    }

    /// Checks if a reference exists in the repository.
    ///
    /// # Arguments
    /// * `reference_name` - The name of the reference to check
    ///
    /// # Returns
    /// * `Ok(true)` if the reference exists
    /// * `Ok(false)` if the reference doesn't exist
    /// * `Err` if there was an error checking
    async fn reference_exists(&self, reference_name: &str) -> Result<bool> {
        let owner = self.get_repo_owner();
        let name = self.get_repo_name();
        let git_ref = self.get_git_ref();
        let url = format!(
            "{GITHUB_API_BASE}/repos/{owner}/{name}/contents/{reference_name}?ref={git_ref}"
        );

        let client = reqwest::Client::builder()
            .user_agent("avocado-cli")
            .build()?;

        let response = client.get(&url).send().await?;

        Ok(response.status().is_success())
    }

    /// Fetches file modes from the Git Trees API for a directory.
    ///
    /// # Arguments
    /// * `repo_owner` - The repository owner
    /// * `repo_name` - The repository name
    /// * `git_ref` - The git ref (branch/commit) to fetch from
    /// * `path` - The path within the repository (empty for root)
    ///
    /// # Returns
    /// * `Ok(HashMap<String, String>)` mapping file paths to their modes
    /// * `Err` if there was an error fetching the tree
    async fn fetch_file_modes(
        repo_owner: &str,
        repo_name: &str,
        git_ref: &str,
        path: &str,
    ) -> Result<HashMap<String, String>> {
        let url = format!(
            "{GITHUB_API_BASE}/repos/{repo_owner}/{repo_name}/git/trees/{git_ref}?recursive=1"
        );

        let client = reqwest::Client::builder()
            .user_agent("avocado-cli")
            .build()?;

        let response = client
            .get(&url)
            .send()
            .await
            .with_context(|| format!("Failed to fetch tree from {url}"))?;

        if !response.status().is_success() {
            // Fall back to plain files when the tree API is unavailable.
            return Ok(HashMap::new());
        }

        let tree: GitHubTree = response
            .json()
            .await
            .with_context(|| "Failed to parse GitHub tree API response")?;

        let mut modes = HashMap::new();
        let prefix = if path.is_empty() {
            String::new()
        } else {
            format!("{path}/")
        };

        for entry in tree.tree {
            if entry.entry_type == "blob" {
                // Store mode relative to the requested path
                if path.is_empty() {
                    modes.insert(entry.path, entry.mode);
                } else if entry.path.starts_with(&prefix) {
                    let relative_path = entry.path.strip_prefix(&prefix).unwrap_or(&entry.path);
                    modes.insert(relative_path.to_string(), entry.mode);
                } else if entry.path == path {
                    // Handle case where path points to a single file
                    modes.insert(entry.path.clone(), entry.mode);
                }
            }
        }

        Ok(modes)
    }

    /// Downloads a file from GitHub and saves it to the specified path.
    ///
    /// # Arguments
    /// * `download_url` - The URL to download the file from
    /// * `dest_path` - The destination path to save the file
    /// * `mode` - The Git tree mode, if available
    /// * `project_root` - The directory the project is created in
    /// * `listed_as_symlink` - Whether GitHub lists the item as a symlink
    ///
    /// # Returns
    /// * `Ok(())` if successful
    /// * `Err` if there was an error downloading or saving the file
    async fn download_file(
        download_url: &str,
        dest_path: &Path,
        mode: Option<&str>,
        project_root: &Path,
        listed_as_symlink: bool,
    ) -> Result<()> {
        let client = reqwest::Client::builder()
            .user_agent("avocado-cli")
            .build()?;

        let response = client
            .get(download_url)
            .send()
            .await
            .with_context(|| format!("Failed to download file from {download_url}"))?;

        if !response.status().is_success() {
            anyhow::bail!("Failed to download file: HTTP {}", response.status());
        }

        let content = response
            .bytes()
            .await
            .with_context(|| "Failed to read response content")?;

        // Create parent directories if they don't exist
        if let Some(parent) = dest_path.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("Failed to create directory '{}'", parent.display()))?;
        }

        Self::write_downloaded_file(dest_path, &content, mode, project_root, listed_as_symlink)
    }

    fn write_downloaded_file(
        dest_path: &Path,
        content: &[u8],
        mode: Option<&str>,
        project_root: &Path,
        listed_as_symlink: bool,
    ) -> Result<()> {
        if mode == Some(SYMLINK_MODE) {
            let path = dest_path.display();
            anyhow::ensure!(!content.is_empty(), "Symlink '{path}' has an empty target");
            anyhow::ensure!(
                !content.contains(&0),
                "Symlink '{path}' has a NUL byte in its target"
            );

            let Err(reason) = Self::create_symlink(dest_path, content, project_root) else {
                return Ok(());
            };
            // Earlier releases skipped these, and wrote the rest as regular files.
            if listed_as_symlink {
                let target = String::from_utf8_lossy(content);
                let target = target.escape_debug();
                eprintln!("Warning: Skipping symlink '{path}' -> '{target}': {reason}");
                return Ok(());
            }
            eprintln!("Warning: Writing symlink '{path}' as a regular file: {reason}");
        }

        Self::remove_destination_symlink(dest_path)?;
        fs::write(dest_path, content)
            .with_context(|| format!("Failed to write file '{}'", dest_path.display()))?;

        #[cfg(unix)]
        if mode == Some("100755") {
            let mut perms = fs::metadata(dest_path)
                .with_context(|| format!("Failed to get metadata for '{}'", dest_path.display()))?
                .permissions();
            // Add execute bits corresponding to existing read bits.
            let mode = perms.mode();
            perms.set_mode(mode | ((mode & 0o444) >> 2));
            fs::set_permissions(dest_path, perms).with_context(|| {
                format!("Failed to set permissions for '{}'", dest_path.display())
            })?;
        }

        Ok(())
    }

    #[cfg(unix)]
    fn create_symlink(path: &Path, target: &[u8], project_root: &Path) -> std::io::Result<()> {
        use std::io::Error;
        use std::os::unix::ffi::OsStrExt;

        let target = Path::new(std::ffi::OsStr::from_bytes(target));
        let link = path.strip_prefix(project_root).map_err(Error::other)?;
        if link.as_os_str().eq_ignore_ascii_case(".gitignore") {
            return Err(Error::other("Git does not read a linked .gitignore"));
        }
        if !Self::link_stays_in_project(link, target) {
            return Err(Error::other("it may lead outside the project"));
        }
        // Moved into place, so a failure leaves whatever is at `path` alone.
        let staging = tempfile::tempdir_in(path.parent().unwrap_or(project_root))?;
        let staged = staging.path().join("link");
        symlink(target, &staged)?;
        fs::rename(staged, path)
    }

    #[cfg(not(unix))]
    fn create_symlink(_path: &Path, _target: &[u8], _project_root: &Path) -> std::io::Result<()> {
        Err(std::io::Error::other(
            "links are not supported on this platform",
        ))
    }

    /// Commands write all over the project later, so no link may lead out of it.
    /// `..` after a name is refused too: the name may be a link to somewhere shallower.
    #[cfg(unix)]
    fn link_stays_in_project(link: &Path, target: &Path) -> bool {
        use std::path::Component;

        // Overlay links are copied into `.avocado/` at another depth, so nothing may
        // link to them there.
        let in_scratch = |path: &Path| {
            path.components()
                .any(|part| part.as_os_str().eq_ignore_ascii_case(".avocado"))
        };
        if in_scratch(link) || in_scratch(target) {
            return false;
        }

        let mut depth = link.components().count().saturating_sub(1);
        let mut named = false;
        target.components().all(|component| match component {
            Component::CurDir => true,
            Component::ParentDir if !named && depth > 0 => {
                depth -= 1;
                true
            }
            Component::Normal(_) => {
                named = true;
                true
            }
            _ => false,
        })
    }

    fn remove_destination_symlink(path: &Path) -> Result<()> {
        let metadata = match path.symlink_metadata() {
            Ok(metadata) => metadata,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(err) => {
                return Err(err)
                    .with_context(|| format!("Failed to get metadata for '{}'", path.display()));
            }
        };
        if metadata.file_type().is_symlink() {
            #[cfg(windows)]
            {
                use std::os::windows::fs::FileTypeExt;

                if metadata.file_type().is_symlink_dir() {
                    return fs::remove_dir(path)
                        .with_context(|| format!("Failed to remove symlink '{}'", path.display()));
                }
            }
            fs::remove_file(path)
                .with_context(|| format!("Failed to remove symlink '{}'", path.display()))?;
        }
        Ok(())
    }

    fn create_download_directory(path: &Path) -> Result<()> {
        Self::remove_destination_symlink(path)?;
        fs::create_dir_all(path)
            .with_context(|| format!("Failed to create directory '{}'", path.display()))
    }

    /// Downloads the avocado.yaml file from a reference and returns its content.
    ///
    /// # Arguments
    /// * `reference_name` - The name of the reference folder
    ///
    /// # Returns
    /// * `Ok(String)` with the file content if successful
    /// * `Err` if the file doesn't exist or cannot be downloaded
    async fn download_reference_config(&self, reference_name: &str) -> Result<String> {
        let owner = self.get_repo_owner();
        let name = self.get_repo_name();
        let git_ref = self.get_git_ref();
        let url = format!(
            "{GITHUB_API_BASE}/repos/{owner}/{name}/contents/{reference_name}/avocado.yaml?ref={git_ref}"
        );

        let client = reqwest::Client::builder()
            .user_agent("avocado-cli")
            .build()?;

        let response = client.get(&url).send().await.with_context(|| {
            format!("Failed to fetch avocado.yaml from reference '{reference_name}'")
        })?;

        if !response.status().is_success() {
            anyhow::bail!("Reference '{reference_name}' does not contain an avocado.yaml file");
        }

        let content: GitHubContent = response
            .json()
            .await
            .with_context(|| "Failed to parse GitHub API response")?;

        if let Some(download_url) = content.download_url {
            let file_response = client
                .get(&download_url)
                .send()
                .await
                .with_context(|| "Failed to download avocado.yaml")?;

            let file_content = file_response
                .text()
                .await
                .with_context(|| "Failed to read avocado.yaml content")?;

            Ok(file_content)
        } else {
            anyhow::bail!("Could not get download URL for avocado.yaml");
        }
    }

    /// Checks if a target is supported in the given TOML content.
    ///
    /// # Arguments
    /// * `yaml_content` - The content of the avocado.yaml file
    /// * `target` - The target to check for
    ///
    /// # Returns
    /// * `Ok(true)` if the target is supported or if supported_targets contains "*"
    /// * `Ok(false)` if the target is not supported
    /// * `Err` if the YAML cannot be parsed or doesn't have supported_targets
    fn is_target_supported(yaml_content: &str, target: &str) -> Result<bool> {
        let config: serde_yaml::Value =
            serde_yaml::from_str(yaml_content).with_context(|| "Failed to parse avocado.yaml")?;

        let supported_targets_value = config.get("supported_targets").ok_or_else(|| {
            anyhow::anyhow!("Reference avocado.yaml missing 'supported_targets' field")
        })?;

        // Handle supported_targets as a string (e.g., "*")
        if let Some(s) = supported_targets_value.as_str() {
            return Ok(s == "*");
        }

        // Handle supported_targets as an array
        if let Some(array) = supported_targets_value.as_sequence() {
            // Check if "*" is in supported_targets (means all targets supported)
            let has_wildcard = array.iter().any(|v| v.as_str() == Some("*"));

            if has_wildcard {
                return Ok(true);
            }

            // Check if the specific target is in supported_targets
            let is_supported = array.iter().any(|v| v.as_str() == Some(target));

            return Ok(is_supported);
        }

        anyhow::bail!("supported_targets must be either a string or an array");
    }

    /// Updates the default_target in the avocado.yaml file.
    ///
    /// # Arguments
    /// * `yaml_path` - Path to the avocado.yaml file
    /// * `new_target` - The new target to set as default
    ///
    /// # Returns
    /// * `Ok(())` if successful
    /// * `Err` if the file cannot be read, parsed, or written
    fn update_default_target(yaml_path: &Path, new_target: &str) -> Result<()> {
        let content = fs::read_to_string(yaml_path)
            .with_context(|| format!("Failed to read '{}'", yaml_path.display()))?;

        // Parse as serde_yaml::Value to preserve structure
        let mut config: serde_yaml::Value =
            serde_yaml::from_str(&content).with_context(|| "Failed to parse avocado.yaml")?;

        // Update the default_target field
        if let Some(mapping) = config.as_mapping_mut() {
            mapping.insert(
                serde_yaml::Value::String("default_target".to_string()),
                serde_yaml::Value::String(new_target.to_string()),
            );
        } else {
            anyhow::bail!("avocado.yaml is not a valid YAML mapping");
        }

        // Write back to file
        let updated_content =
            serde_yaml::to_string(&config).with_context(|| "Failed to serialize updated config")?;

        fs::write(yaml_path, updated_content).with_context(|| {
            format!(
                "Failed to write updated config to '{}'",
                yaml_path.display()
            )
        })?;

        Ok(())
    }

    /// Recursively downloads all contents from a GitHub directory.
    ///
    /// # Arguments
    /// * `reference_name` - The name of the reference folder
    /// * `github_path` - The path within the repository
    /// * `local_base_path` - The base local path to download to
    /// * `repo_owner` - The repository owner
    /// * `repo_name` - The repository name
    /// * `git_ref` - The git ref (branch/commit) to fetch from
    /// * `file_modes` - Map of file paths to their Git modes
    ///
    /// # Returns
    /// * `Ok(())` if successful
    /// * `Err` if there was an error downloading the contents
    fn download_reference_contents<'a>(
        reference_name: &'a str,
        github_path: &'a str,
        local_base_path: &'a Path,
        repo_owner: &'a str,
        repo_name: &'a str,
        git_ref: &'a str,
        file_modes: &'a HashMap<String, String>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send + 'a>> {
        Box::pin(async move {
            let url = format!(
                "{GITHUB_API_BASE}/repos/{repo_owner}/{repo_name}/contents/{github_path}?ref={git_ref}"
            );

            let client = reqwest::Client::builder()
                .user_agent("avocado-cli")
                .build()?;

            let response = client
                .get(&url)
                .send()
                .await
                .with_context(|| format!("Failed to fetch contents from {url}"))?;

            if !response.status().is_success() {
                anyhow::bail!(
                    "Failed to fetch contents: HTTP {}. The reference '{reference_name}' may not exist.",
                    response.status()
                );
            }

            let contents: Vec<GitHubContent> = response
                .json()
                .await
                .with_context(|| "Failed to parse GitHub API response")?;

            for item in contents {
                let relative_path = item
                    .path
                    .strip_prefix(&format!("{reference_name}/"))
                    .unwrap_or(&item.path);

                let local_path = local_base_path.join(relative_path);

                // Check if this is a submodule (can appear as type "submodule" or "file")
                if Self::is_submodule(&item, repo_owner, repo_name) {
                    // Try to get submodule info from submodule_git_url first, then fall back to git_url
                    let submodule_info = if let Some(ref submodule_url) = item.submodule_git_url {
                        item.sha.as_ref().and_then(|sha| {
                            Self::parse_github_url(submodule_url)
                                .map(|(owner, repo)| (owner, repo, sha.clone()))
                        })
                    } else {
                        // Parse from git_url (format: https://api.github.com/repos/{owner}/{repo}/git/trees/{sha})
                        item.git_url
                            .as_ref()
                            .and_then(|url| Self::parse_git_api_url(url))
                    };

                    if let Some((sub_owner, sub_repo, sha)) = submodule_info {
                        if !is_json_output_active() {
                            println!("  Downloading submodule {relative_path} from {sub_owner}/{sub_repo}@{sha}...");
                        }
                        Self::create_download_directory(&local_path)?;
                        Self::download_submodule_contents(
                            &sub_owner,
                            &sub_repo,
                            &sha,
                            "",
                            &local_path,
                            local_base_path,
                        )
                        .await?;
                    } else if !is_json_output_active() {
                        println!(
                            "  Warning: Submodule '{relative_path}' missing required info, skipping"
                        );
                    }
                } else {
                    let mode = item.mode(file_modes, relative_path);
                    if let Some(download_url) = item.download_url_for_mode(mode)? {
                        if !is_json_output_active() {
                            println!("  Downloading {relative_path}...");
                        }
                        Self::download_file(
                            download_url,
                            &local_path,
                            mode,
                            local_base_path,
                            item.is_listed_as_symlink(),
                        )
                        .await?;
                    } else if item.item_type == "dir" {
                        Self::create_download_directory(&local_path)?;
                        Self::download_reference_contents(
                            reference_name,
                            &item.path,
                            local_base_path,
                            repo_owner,
                            repo_name,
                            git_ref,
                            file_modes,
                        )
                        .await?;
                    }
                }
            }

            Ok(())
        })
    }

    /// Parses a GitHub URL to extract owner and repo name.
    ///
    /// Supports formats:
    /// - https://github.com/owner/repo.git
    /// - https://github.com/owner/repo
    /// - git://github.com/owner/repo.git
    /// - git@github.com:owner/repo.git
    ///
    /// # Arguments
    /// * `url` - The GitHub URL to parse
    ///
    /// # Returns
    /// * `Some((owner, repo))` if parsing succeeded
    /// * `None` if the URL format is not recognized
    fn parse_github_url(url: &str) -> Option<(String, String)> {
        // Handle git@github.com:owner/repo.git format
        if url.starts_with("git@github.com:") {
            let path = url.strip_prefix("git@github.com:")?;
            let path = path.strip_suffix(".git").unwrap_or(path);
            let parts: Vec<&str> = path.split('/').collect();
            if parts.len() >= 2 {
                return Some((parts[0].to_string(), parts[1].to_string()));
            }
            return None;
        }

        // Handle https:// and git:// URLs
        let url = url
            .strip_prefix("https://github.com/")
            .or_else(|| url.strip_prefix("git://github.com/"))?;
        let url = url.strip_suffix(".git").unwrap_or(url);
        let parts: Vec<&str> = url.split('/').collect();
        if parts.len() >= 2 {
            Some((parts[0].to_string(), parts[1].to_string()))
        } else {
            None
        }
    }

    /// Parses a GitHub API git_url to extract owner, repo, and SHA.
    ///
    /// The git_url for submodules has the format:
    /// https://api.github.com/repos/{owner}/{repo}/git/trees/{sha}
    ///
    /// # Arguments
    /// * `git_url` - The GitHub API git URL
    ///
    /// # Returns
    /// * `Some((owner, repo, sha))` if parsing succeeded
    /// * `None` if the URL format is not recognized
    fn parse_git_api_url(git_url: &str) -> Option<(String, String, String)> {
        // Format: https://api.github.com/repos/{owner}/{repo}/git/trees/{sha}
        let url = git_url.strip_prefix("https://api.github.com/repos/")?;
        let parts: Vec<&str> = url.split('/').collect();
        // Expected: [owner, repo, "git", "trees", sha]
        if parts.len() >= 5 && parts[2] == "git" && parts[3] == "trees" {
            Some((
                parts[0].to_string(),
                parts[1].to_string(),
                parts[4].to_string(),
            ))
        } else {
            None
        }
    }

    /// Checks if a GitHubContent item is a submodule.
    ///
    /// Submodules in GitHub's API can appear as either:
    /// - type: "submodule" with submodule_git_url
    /// - type: "file" with size: 0, download_url: null, and git_url pointing to another repo's tree
    fn is_submodule(item: &GitHubContent, current_owner: &str, current_repo: &str) -> bool {
        if item.item_type == "submodule" {
            return true;
        }

        // Check for submodules that appear as files
        if item.item_type == "file" && item.download_url.is_none() && item.size == Some(0) {
            // Check if git_url points to a different repository
            if let Some(ref git_url) = item.git_url {
                if let Some((owner, repo, _)) = Self::parse_git_api_url(git_url) {
                    // If the git_url points to a different repo, it's a submodule
                    return owner != current_owner || repo != current_repo;
                }
            }
        }

        false
    }

    /// Recursively downloads all contents from a GitHub submodule at a specific commit.
    ///
    /// # Arguments
    /// * `repo_owner` - The submodule repository owner
    /// * `repo_name` - The submodule repository name
    /// * `git_ref` - The git ref (commit SHA) to fetch from
    /// * `path` - The path within the submodule repository (empty for root)
    /// * `local_path` - The local path to download to
    /// * `project_root` - The directory the project is created in
    ///
    /// # Returns
    /// * `Ok(())` if successful
    /// * `Err` if there was an error downloading the contents
    fn download_submodule_contents<'a>(
        repo_owner: &'a str,
        repo_name: &'a str,
        git_ref: &'a str,
        path: &'a str,
        local_path: &'a Path,
        project_root: &'a Path,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send + 'a>> {
        Box::pin(async move {
            // Fetch file modes for the submodule
            let file_modes = Self::fetch_file_modes(repo_owner, repo_name, git_ref, path).await?;

            let url = if path.is_empty() {
                format!("{GITHUB_API_BASE}/repos/{repo_owner}/{repo_name}/contents?ref={git_ref}")
            } else {
                format!(
                    "{GITHUB_API_BASE}/repos/{repo_owner}/{repo_name}/contents/{path}?ref={git_ref}"
                )
            };

            let client = reqwest::Client::builder()
                .user_agent("avocado-cli")
                .build()?;

            let response = client
                .get(&url)
                .send()
                .await
                .with_context(|| format!("Failed to fetch submodule contents from {url}"))?;

            if !response.status().is_success() {
                anyhow::bail!(
                    "Failed to fetch submodule contents: HTTP {}",
                    response.status()
                );
            }

            let contents: Vec<GitHubContent> = response
                .json()
                .await
                .with_context(|| "Failed to parse GitHub API response for submodule")?;

            for item in contents {
                let item_name = item.path.rsplit('/').next().unwrap_or(&item.path);
                let item_local_path = local_path.join(item_name);

                // Check if this is a submodule (can appear as type "submodule" or "file")
                if Self::is_submodule(&item, repo_owner, repo_name) {
                    // Try to get submodule info from submodule_git_url first, then fall back to git_url
                    let submodule_info = if let Some(ref submodule_url) = item.submodule_git_url {
                        item.sha.as_ref().and_then(|sha| {
                            Self::parse_github_url(submodule_url)
                                .map(|(owner, repo)| (owner, repo, sha.clone()))
                        })
                    } else {
                        // Parse from git_url (format: https://api.github.com/repos/{owner}/{repo}/git/trees/{sha})
                        item.git_url
                            .as_ref()
                            .and_then(|url| Self::parse_git_api_url(url))
                    };

                    if let Some((sub_owner, sub_repo, sha)) = submodule_info {
                        if !is_json_output_active() {
                            println!("    Downloading nested submodule {item_name} from {sub_owner}/{sub_repo}@{sha}...");
                        }
                        Self::create_download_directory(&item_local_path)?;
                        Self::download_submodule_contents(
                            &sub_owner,
                            &sub_repo,
                            &sha,
                            "",
                            &item_local_path,
                            project_root,
                        )
                        .await?;
                    }
                } else {
                    let mode = item.mode(&file_modes, item_name);
                    if let Some(download_url) = item.download_url_for_mode(mode)? {
                        Self::download_file(
                            download_url,
                            &item_local_path,
                            mode,
                            project_root,
                            item.is_listed_as_symlink(),
                        )
                        .await?;
                    } else if item.item_type == "dir" {
                        Self::create_download_directory(&item_local_path)?;
                        Self::download_submodule_contents(
                            repo_owner,
                            repo_name,
                            git_ref,
                            &item.path,
                            &item_local_path,
                            project_root,
                        )
                        .await?;
                    }
                }
            }

            Ok(())
        })
    }

    /// Creates a .gitignore file with Avocado-specific entries.
    ///
    /// # Arguments
    /// * `directory` - The directory to create the .gitignore file in
    ///
    /// # Returns
    /// * `Ok(())` if successful
    /// * `Err` if the file cannot be written
    fn create_gitignore(&self, directory: &str) -> Result<()> {
        let gitignore_path = Path::new(directory).join(".gitignore");

        // Don't overwrite existing .gitignore files
        if gitignore_path.exists() {
            // Read existing content
            let existing_content = fs::read_to_string(&gitignore_path).with_context(|| {
                format!("Failed to read existing '{}'", gitignore_path.display())
            })?;

            // Ensure both the legacy state file and the `.avocado/` scratch dir
            // are ignored. `avocado.lock` is intentionally NOT ignored — it's a
            // tracked, committed pin file (like Cargo.lock).
            //
            // Match whole lines (trimmed), not substrings: a substring test would
            // treat a pre-existing `.avocado/lock.json` line as already covering
            // `.avocado/` (so the broad scratch ignore is never added), and a bare
            // `.avocado` entry would both fail a `.avocado/` substring test and be
            // double-appended.
            let existing_lines: std::collections::HashSet<&str> =
                existing_content.lines().map(str::trim).collect();
            let mut to_add = String::new();
            if !existing_lines.contains(".avocado-state") {
                to_add.push_str(".avocado-state\n");
            }
            if !existing_lines.contains(".avocado/") {
                to_add.push_str(".avocado/\n");
            }
            if !to_add.is_empty() {
                let mut updated_content = existing_content;
                if !updated_content.ends_with('\n') {
                    updated_content.push('\n');
                }
                updated_content.push_str("\n# Avocado scratch + state (avocado.lock is tracked)\n");
                updated_content.push_str(&to_add);

                fs::write(&gitignore_path, updated_content)
                    .with_context(|| format!("Failed to update '{}'", gitignore_path.display()))?;

                self.emit_info("✓ Updated .gitignore to ignore Avocado scratch files.");
            }

            return Ok(());
        }

        // Create new .gitignore with Avocado-specific entries. `avocado.lock`
        // is deliberately tracked (committed), so it is not listed here.
        let gitignore_content =
            "# Avocado scratch + state (avocado.lock is tracked)\n.avocado-state\n.avocado/\n";

        fs::write(&gitignore_path, gitignore_content).with_context(|| {
            format!(
                "Failed to write .gitignore file '{}'",
                gitignore_path.display()
            )
        })?;

        self.emit_info("✓ Created .gitignore file.");

        Ok(())
    }

    /// Executes the init command, creating the avocado.yaml configuration file.
    ///
    /// # Returns
    /// * `Ok(())` if the initialization was successful
    /// * `Err` if there was an error during initialization
    ///
    /// # Errors
    /// This function will return an error if:
    /// * The target directory cannot be created
    /// * The avocado.yaml file already exists
    /// * The configuration file cannot be written
    /// * The reference doesn't exist (when using --reference)
    /// * There was an error downloading reference contents
    pub async fn execute(&self) -> Result<()> {
        // Flip the process-wide JSON flag for the lifetime of this call
        // so static helpers (the recursive directory downloader) can
        // suppress their progress println!s without us threading a
        // formatter through their signatures.
        let _json_guard = if self.output.is_json() {
            Some(JsonOutputGuard::enable())
        } else {
            None
        };
        // The desktop app wants any error visible as a structured event,
        // not just propagated through the anyhow chain. Wrap the real
        // body so we can serialize the failure before re-raising.
        let result = self.execute_inner().await;
        if let Err(ref e) = result {
            if self.output.is_json() {
                emit_json_event(&serde_json::json!({
                    "event": "error",
                    "message": e.to_string(),
                }));
            }
        }
        result
    }

    async fn execute_inner(&self) -> Result<()> {
        let destination = self.destination();
        let destination_str = destination.display().to_string();

        // Validate mutually exclusive options
        if self.reference_branch.is_some() && self.reference_commit.is_some() {
            anyhow::bail!(
                "Cannot specify both --reference-branch and --reference-commit. Please use only one."
            );
        }

        // Create the destination dir if it doesn't exist. With --name
        // this is the new subdir; without --name it's the bare directory
        // (matching the historical behavior).
        if !destination.exists() {
            fs::create_dir_all(&destination)
                .with_context(|| format!("Failed to create directory '{destination_str}'"))?;
        }

        // If reference is specified, download the reference project
        if let Some(ref_name) = &self.reference {
            let reference_source = self.get_reference_source();
            self.emit_info(format!("Initializing from reference '{ref_name}'..."));

            // Print source info if using non-default values
            if self.reference_repo.is_some()
                || self.reference_branch.is_some()
                || self.reference_commit.is_some()
            {
                self.emit_info(format!("Using source: {reference_source}"));
            }

            // Check if reference exists
            self.emit_info(format!("Checking if reference '{ref_name}' exists..."));
            if !self.reference_exists(ref_name).await? {
                anyhow::bail!(
                    "Reference '{ref_name}' not found in {reference_source}. \
                    Please check the available references at https://github.com/{}/{}/tree/{}",
                    self.get_repo_owner(),
                    self.get_repo_name(),
                    self.get_git_ref()
                );
            }

            // If both reference and target are specified, validate target support
            if let Some(target) = &self.target {
                self.emit_info(format!(
                    "Validating target '{target}' is supported by reference '{ref_name}'..."
                ));

                // Download and parse the reference's avocado.yaml
                let toml_content = self.download_reference_config(ref_name).await?;

                // Check if target is supported
                if !Self::is_target_supported(&toml_content, target)? {
                    anyhow::bail!(
                        "Target '{target}' is not supported by reference '{ref_name}'. \
                        Please check the reference's avocado.yaml for supported_targets."
                    );
                }

                self.emit_info(format!(
                    "✓ Target '{target}' is supported by reference '{ref_name}'."
                ));
            }

            // Fetch Git modes to preserve executable files and symlinks.
            let file_modes = Self::fetch_file_modes(
                self.get_repo_owner(),
                self.get_repo_name(),
                self.get_git_ref(),
                ref_name,
            )
            .await?;

            // Download all contents from the reference
            self.emit_info("Downloading reference contents...");
            Self::download_reference_contents(
                ref_name,
                ref_name,
                &destination,
                self.get_repo_owner(),
                self.get_repo_name(),
                self.get_git_ref(),
                &file_modes,
            )
            .await?;

            // If a target was specified, update the default_target in the downloaded avocado.yaml
            if let Some(target) = &self.target {
                let toml_path = destination.join("avocado.yaml");
                if toml_path.exists() {
                    self.emit_info(format!("Updating default_target to '{target}'..."));
                    Self::update_default_target(&toml_path, target)?;
                    self.emit_info(format!("✓ Updated default_target to '{target}'."));
                }
            }

            let canonical = destination
                .canonicalize()
                .unwrap_or_else(|_| destination.clone());
            if !self.output.is_json() {
                println!(
                    "✓ Successfully initialized project from reference '{ref_name}' in '{}'.",
                    canonical.display()
                );
            }
        } else {
            // Original behavior: create avocado.yaml from template
            let target = self
                .target
                .as_deref()
                .unwrap_or_else(|| Self::get_default_target());

            // Create the avocado.yaml file path
            let toml_path = destination.join("avocado.yaml");

            // Check if configuration file already exists
            if toml_path.exists() {
                anyhow::bail!(
                    "Configuration file '{}' already exists.",
                    toml_path.display()
                );
            }

            // Load the configuration template for the target
            let config_content = Self::load_config_template(target, self.minimal);

            // Write the configuration file
            fs::write(&toml_path, config_content).with_context(|| {
                format!(
                    "Failed to write configuration file '{}'",
                    toml_path.display()
                )
            })?;

            let canonical_toml = toml_path
                .canonicalize()
                .unwrap_or_else(|_| toml_path.clone());
            if !self.output.is_json() {
                println!("✓ Created config at {}.", canonical_toml.display());
            }
        }

        // Create .gitignore file (for both reference and non-reference paths)
        self.create_gitignore(&destination.display().to_string())?;

        // Final JSON event so consumers know we're done. Carries
        // enough metadata for the app to navigate into the project
        // without a follow-up call.
        if self.output.is_json() {
            let canonical = destination
                .canonicalize()
                .unwrap_or_else(|_| destination.clone());
            let inferred_name = self
                .name
                .clone()
                .or_else(|| self.reference.clone())
                .or_else(|| {
                    canonical
                        .file_name()
                        .and_then(|s| s.to_str())
                        .map(|s| s.to_string())
                });
            emit_json_event(&serde_json::json!({
                "event": "complete",
                "destination": canonical.display().to_string(),
                "name": inferred_name,
                "reference": self.reference.clone(),
            }));
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use tempfile::TempDir;

    #[tokio::test]
    async fn template_requirement_matches_prerelease() {
        let temp_dir = TempDir::new().unwrap();
        let temp_path = temp_dir.path().to_str().unwrap();

        let init_cmd = InitCommand::new(
            None,
            Some(temp_path.to_string()),
            None,
            None,
            None,
            None,
            None,
            OutputFormat::Human,
        );
        init_cmd.execute().await.unwrap();

        let content = fs::read_to_string(PathBuf::from(temp_path).join("avocado.yaml")).unwrap();
        let yaml: serde_yaml::Value = serde_yaml::from_str(&content).unwrap();
        let requirement = yaml["cli_requirement"].as_str().unwrap();
        assert_eq!(requirement, ">=1.0.0");

        let dev = semver::Version::parse("1.1.0-dev").unwrap();
        let old = semver::Version::parse("0.99.0").unwrap();
        assert!(crate::utils::version::cli_requirement_satisfied_by(requirement, &dev).unwrap());
        assert!(!crate::utils::version::cli_requirement_satisfied_by(requirement, &old).unwrap());
    }

    #[tokio::test]
    async fn minimal_output_is_valid() {
        let temp_dir = TempDir::new().unwrap();
        let temp_path = temp_dir.path().to_str().unwrap();

        let init_cmd = InitCommand::new(
            Some("qemux86-64".to_string()),
            Some(temp_path.to_string()),
            None,
            None,
            None,
            None,
            None,
            OutputFormat::Human,
        )
        .with_minimal(true);
        init_cmd.execute().await.unwrap();

        let content = fs::read_to_string(PathBuf::from(temp_path).join("avocado.yaml")).unwrap();
        for dropped in ["avocado-ext-dev", "avocado-ext-sshd-dev", "avocado-bsp-"] {
            assert!(!content.contains(dropped), "minimal output kept {dropped}");
        }

        let yaml: serde_yaml::Value = serde_yaml::from_str(&content).unwrap();
        let runtime_exts: Vec<&str> = yaml["runtimes"]["dev"]["extensions"]
            .as_sequence()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(runtime_exts, vec!["app"]);
        let ext_names: Vec<&str> = yaml["extensions"]
            .as_mapping()
            .unwrap()
            .keys()
            .map(|k| k.as_str().unwrap())
            .collect();
        assert_eq!(ext_names, vec!["app"]);

        let report = crate::commands::config_validate::validate(&content);
        assert!(report.errors.is_empty(), "{:?}", report.errors);
    }

    #[tokio::test]
    async fn default_output_keeps_remote_extensions() {
        let temp_dir = TempDir::new().unwrap();
        let temp_path = temp_dir.path().to_str().unwrap();

        let init_cmd = InitCommand::new(
            None,
            Some(temp_path.to_string()),
            None,
            None,
            None,
            None,
            None,
            OutputFormat::Human,
        );
        init_cmd.execute().await.unwrap();

        let content = fs::read_to_string(PathBuf::from(temp_path).join("avocado.yaml")).unwrap();
        assert!(content.contains("avocado-ext-dev"));
        assert!(content.contains("avocado-ext-sshd-dev"));
        assert!(content.contains("avocado-bsp-"));
    }

    #[tokio::test]
    async fn test_init_default_target() {
        let temp_dir = TempDir::new().unwrap();
        let temp_path = temp_dir.path().to_str().unwrap();

        let init_cmd = InitCommand::new(
            None,
            Some(temp_path.to_string()),
            None,
            None,
            None,
            None,
            None,
            OutputFormat::Human,
        );
        let result = init_cmd.execute().await;

        assert!(result.is_ok());

        let config_path = PathBuf::from(temp_path).join("avocado.yaml");
        assert!(config_path.exists());

        let content = fs::read_to_string(&config_path).unwrap();
        let expected_target = InitCommand::get_default_target();
        assert!(content.contains(&format!("default_target: \"{expected_target}\"")));
        assert!(content.contains("cli_requirement: \">=1.0.0\""));
        assert!(content.contains("distro:"));
        assert!(content.contains("channel: edge"));
        assert!(content.contains("release: 2026"));
        assert!(content.contains("runtimes:"));
        assert!(content.contains("dev:"));
        assert!(content.contains("packages:"));
        assert!(content.contains("avocado-runtime:"));
        assert!(content.contains("avocado-ext-dev:"));
        assert!(content.contains("type: package"));
        assert!(
            content.contains("image: \"docker.io/avocadolinux/sdk:{{ config.distro.release }}\"")
        );
        // Empty root password now comes from the `dev` permissions profile
        // referenced by rootfs/initramfs, not a standalone `config` confext.
        assert!(content.contains("permissions:"));
        assert!(content.contains("rootfs:"));
        assert!(content.contains("initramfs:"));
        assert!(content.contains("extensions:"));
        assert!(content.contains("app:"));
        assert!(content.contains("- sysext"));
        assert!(content.contains("- confext"));
        assert!(content.contains("avocado-sdk-toolchain: \"*\""));
    }

    #[tokio::test]
    async fn test_init_custom_target() {
        let temp_dir = TempDir::new().unwrap();
        let temp_path = temp_dir.path().to_str().unwrap();

        let init_cmd = InitCommand::new(
            Some("custom-arch".to_string()),
            Some(temp_path.to_string()),
            None,
            None,
            None,
            None,
            None,
            OutputFormat::Human,
        );
        let result = init_cmd.execute().await;

        assert!(result.is_ok());

        let config_path = PathBuf::from(temp_path).join("avocado.yaml");
        let content = fs::read_to_string(&config_path).unwrap();
        assert!(content.contains("default_target: \"custom-arch\""));
    }

    #[tokio::test]
    async fn test_init_file_already_exists() {
        let temp_dir = TempDir::new().unwrap();
        let temp_path = temp_dir.path().to_str().unwrap();
        let config_path = PathBuf::from(temp_path).join("avocado.yaml");

        // Create existing file
        fs::write(&config_path, "existing content").unwrap();

        let init_cmd = InitCommand::new(
            None,
            Some(temp_path.to_string()),
            None,
            None,
            None,
            None,
            None,
            OutputFormat::Human,
        );
        let result = init_cmd.execute().await;

        assert!(result.is_err());
        let error_msg = result.unwrap_err().to_string();
        assert!(error_msg.contains("already exists"));
    }

    #[tokio::test]
    async fn test_init_creates_directory() {
        let temp_dir = TempDir::new().unwrap();
        let new_dir_path = temp_dir.path().join("new_project");
        let new_dir_str = new_dir_path.to_str().unwrap();

        let init_cmd = InitCommand::new(
            None,
            Some(new_dir_str.to_string()),
            None,
            None,
            None,
            None,
            None,
            OutputFormat::Human,
        );
        let result = init_cmd.execute().await;

        assert!(result.is_ok());
        assert!(new_dir_path.exists());

        let config_path = new_dir_path.join("avocado.yaml");
        assert!(config_path.exists());
    }

    #[tokio::test]
    async fn test_init_creates_gitignore() {
        let temp_dir = TempDir::new().unwrap();
        let temp_path = temp_dir.path().to_str().unwrap();

        let init_cmd = InitCommand::new(
            None,
            Some(temp_path.to_string()),
            None,
            None,
            None,
            None,
            None,
            OutputFormat::Human,
        );
        let result = init_cmd.execute().await;

        assert!(result.is_ok());

        let gitignore_path = PathBuf::from(temp_path).join(".gitignore");
        assert!(gitignore_path.exists());

        let content = fs::read_to_string(&gitignore_path).unwrap();
        assert!(content.contains(".avocado-state"));
    }

    #[tokio::test]
    async fn test_init_updates_existing_gitignore() {
        let temp_dir = TempDir::new().unwrap();
        let temp_path = temp_dir.path().to_str().unwrap();
        let gitignore_path = PathBuf::from(temp_path).join(".gitignore");

        // Create existing .gitignore with some content
        fs::write(&gitignore_path, "*.log\n").unwrap();

        let init_cmd = InitCommand::new(
            None,
            Some(temp_path.to_string()),
            None,
            None,
            None,
            None,
            None,
            OutputFormat::Human,
        );
        let result = init_cmd.execute().await;

        assert!(result.is_ok());

        let content = fs::read_to_string(&gitignore_path).unwrap();
        assert!(content.contains("*.log")); // Original content preserved
        assert!(content.contains(".avocado-state")); // New content added
    }

    #[tokio::test]
    async fn test_init_does_not_duplicate_gitignore_entries() {
        let temp_dir = TempDir::new().unwrap();
        let temp_path = temp_dir.path().to_str().unwrap();
        let gitignore_path = PathBuf::from(temp_path).join(".gitignore");

        // Create existing .gitignore with .avocado-state already in it
        fs::write(&gitignore_path, "*.log\n.avocado-state\n").unwrap();

        let init_cmd = InitCommand::new(
            None,
            Some(temp_path.to_string()),
            None,
            None,
            None,
            None,
            None,
            OutputFormat::Human,
        );
        let result = init_cmd.execute().await;

        assert!(result.is_ok());

        let content = fs::read_to_string(&gitignore_path).unwrap();
        // Count occurrences of .avocado-state - should be exactly 1
        let count = content.matches(".avocado-state").count();
        assert_eq!(count, 1);
    }

    /// Helper function to validate that all [ext.<name>] blocks have a version field
    fn validate_ext_versions(config_content: &str, config_name: &str) {
        let config: serde_yaml::Value = serde_yaml::from_str(config_content)
            .unwrap_or_else(|e| panic!("Failed to parse {config_name} config: {e}"));

        // YAML parses ext.app as a nested structure: ext -> app
        // So we need to look for the "ext" key and then check its children
        if let Some(mapping) = config.as_mapping() {
            if let Some(ext_value) = mapping.get(serde_yaml::Value::String("ext".to_string())) {
                if let Some(ext_table) = ext_value.as_mapping() {
                    // Now iterate through each extension (app, config, etc.)
                    for (ext_name_val, ext_config) in ext_table {
                        let ext_name = ext_name_val.as_str().unwrap_or("");
                        if let Some(ext_config_table) = ext_config.as_mapping() {
                            assert!(
                                ext_config_table.contains_key(serde_yaml::Value::String("version".to_string())),
                                "Config '{config_name}' has ext.{ext_name} block without 'version' field. All extension blocks must have a version field."
                            );

                            // Validate that version is a string
                            assert!(
                                ext_config_table
                                    .get(serde_yaml::Value::String("version".to_string()))
                                    .and_then(|v| v.as_str())
                                    .is_some(),
                                "Config '{config_name}' has ext.{ext_name} block with non-string 'version' field"
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn test_all_config_templates_have_ext_versions() {
        // Test default template (substitute {target} placeholder for validation)
        let default_template =
            include_str!("../../configs/default.yaml").replace("{target}", "test-target");
        validate_ext_versions(&default_template, "default.yaml");
    }

    #[tokio::test]
    async fn test_generated_configs_have_ext_versions() {
        // Test that configs generated for various targets have versions.
        // All targets use the default template with target substitution.
        let targets = vec![
            "qemux86-64",
            "qemuarm64",
            "raspberrypi4",
            "jetson-orin-nano-devkit",
            "custom-target",
        ];

        for target in targets {
            let temp_dir = TempDir::new().unwrap();
            let temp_path = temp_dir.path().to_str().unwrap();

            let init_cmd = InitCommand::new(
                Some(target.to_string()),
                Some(temp_path.to_string()),
                None,
                None,
                None,
                None,
                None,
                OutputFormat::Human,
            );
            let result = init_cmd.execute().await;

            assert!(
                result.is_ok(),
                "Failed to initialize config for target '{}': {:?}",
                target,
                result.err()
            );

            let config_path = PathBuf::from(temp_path).join("avocado.yaml");
            let content = fs::read_to_string(&config_path).unwrap_or_else(|e| {
                panic!("Failed to read generated config for target '{target}': {e}")
            });

            validate_ext_versions(&content, &format!("generated config for {target}"));
        }
    }

    #[test]
    fn test_parse_github_url() {
        // Test https://github.com/owner/repo.git format
        assert_eq!(
            InitCommand::parse_github_url("https://github.com/avocado-linux/avocado-os.git"),
            Some(("avocado-linux".to_string(), "avocado-os".to_string()))
        );

        // Test https://github.com/owner/repo format (no .git suffix)
        assert_eq!(
            InitCommand::parse_github_url("https://github.com/avocado-linux/avocado-os"),
            Some(("avocado-linux".to_string(), "avocado-os".to_string()))
        );

        // Test git://github.com/owner/repo.git format
        assert_eq!(
            InitCommand::parse_github_url("git://github.com/avocado-linux/avocado-os.git"),
            Some(("avocado-linux".to_string(), "avocado-os".to_string()))
        );

        // Test git@github.com:owner/repo.git format (SSH)
        assert_eq!(
            InitCommand::parse_github_url("git@github.com:avocado-linux/avocado-os.git"),
            Some(("avocado-linux".to_string(), "avocado-os".to_string()))
        );

        // Test invalid URLs
        assert_eq!(
            InitCommand::parse_github_url("https://gitlab.com/avocado-linux/avocado-os.git"),
            None
        );
        assert_eq!(InitCommand::parse_github_url("invalid-url"), None);
    }

    #[test]
    fn test_parse_git_api_url() {
        // Test valid git API URL format
        assert_eq!(
            InitCommand::parse_git_api_url(
                "https://api.github.com/repos/avocado-linux/ref-rust/git/trees/b075804a37c196f6551d8a497d316ddb61dc44cb"
            ),
            Some((
                "avocado-linux".to_string(),
                "ref-rust".to_string(),
                "b075804a37c196f6551d8a497d316ddb61dc44cb".to_string()
            ))
        );

        // Test another valid URL
        assert_eq!(
            InitCommand::parse_git_api_url(
                "https://api.github.com/repos/owner/repo/git/trees/abc123"
            ),
            Some((
                "owner".to_string(),
                "repo".to_string(),
                "abc123".to_string()
            ))
        );

        // Test invalid URLs
        assert_eq!(
            InitCommand::parse_git_api_url("https://api.github.com/repos/owner/repo/contents/file"),
            None
        );
        assert_eq!(InitCommand::parse_git_api_url("invalid-url"), None);
    }

    #[test]
    fn test_is_submodule() {
        // Test explicit submodule type
        let submodule_item = GitHubContent {
            path: "submodule".to_string(),
            item_type: "submodule".to_string(),
            download_url: None,
            sha: Some("abc123".to_string()),
            submodule_git_url: Some("https://github.com/owner/repo.git".to_string()),
            size: Some(0),
            git_url: None,
        };
        assert!(InitCommand::is_submodule(
            &submodule_item,
            "current-owner",
            "current-repo"
        ));

        // Test submodule appearing as file (size 0, no download_url, git_url points to different repo)
        let submodule_as_file = GitHubContent {
            path: "ref-rust".to_string(),
            item_type: "file".to_string(),
            download_url: None,
            sha: Some("b075804a37c196f6551d8a497d316ddb61dc44cb".to_string()),
            submodule_git_url: None,
            size: Some(0),
            git_url: Some(
                "https://api.github.com/repos/avocado-linux/ref-rust/git/trees/b075804a37c196f6551d8a497d316ddb61dc44cb".to_string()
            ),
        };
        assert!(InitCommand::is_submodule(
            &submodule_as_file,
            "avocado-linux",
            "references"
        ));

        // Test regular file (not a submodule)
        let regular_file = GitHubContent {
            path: "file.txt".to_string(),
            item_type: "file".to_string(),
            download_url: Some("https://example.com/file.txt".to_string()),
            sha: Some("abc123".to_string()),
            submodule_git_url: None,
            size: Some(100),
            git_url: Some(
                "https://api.github.com/repos/avocado-linux/references/git/blobs/abc123"
                    .to_string(),
            ),
        };
        assert!(!InitCommand::is_submodule(
            &regular_file,
            "avocado-linux",
            "references"
        ));

        // Test file in same repo (not a submodule even if size is 0)
        let same_repo_file = GitHubContent {
            path: "empty-file".to_string(),
            item_type: "file".to_string(),
            download_url: None,
            sha: Some("abc123".to_string()),
            submodule_git_url: None,
            size: Some(0),
            git_url: Some(
                "https://api.github.com/repos/avocado-linux/references/git/trees/abc123"
                    .to_string(),
            ),
        };
        assert!(!InitCommand::is_submodule(
            &same_repo_file,
            "avocado-linux",
            "references"
        ));
    }

    #[test]
    fn test_file_modes_lookup_uses_relative_path() {
        // Simulate how fetch_file_modes stores keys when called with
        // path = "rubicon". It strips the prefix, so keys are relative.
        let mut file_modes = HashMap::new();
        file_modes.insert(
            "overlay/usr/lib/rubicon/rubicon-usb-gadget-setup".to_string(),
            "100755".to_string(),
        );
        file_modes.insert("avocado.yaml".to_string(), "100644".to_string());

        // Simulate how download_reference_contents processes an item.
        // item.path from GitHub API includes the reference name prefix:
        let item_path = "rubicon/overlay/usr/lib/rubicon/rubicon-usb-gadget-setup";
        let reference_name = "rubicon";

        // This is how relative_path is computed:
        let relative_path = item_path
            .strip_prefix(&format!("{reference_name}/"))
            .unwrap_or(item_path);

        // Lookup with relative_path MUST find the executable mode
        assert_eq!(
            file_modes.get(relative_path).map(|m| m.as_str()),
            Some("100755"),
            "file_modes.get(relative_path) should find the entry"
        );

        // The full item.path should NOT match (it includes the reference name prefix)
        assert_eq!(
            file_modes.get(item_path).map(|m| m.as_str()),
            None,
            "file_modes.get(item.path) should NOT find the entry"
        );

        // Also verify a non-executable file
        let item_path_yaml = "rubicon/avocado.yaml";
        let relative_path_yaml = item_path_yaml
            .strip_prefix(&format!("{reference_name}/"))
            .unwrap_or(item_path_yaml);

        let is_executable = file_modes
            .get(relative_path_yaml)
            .map(|mode| mode == "100755")
            .unwrap_or(false);
        assert!(!is_executable, "avocado.yaml should not be executable");
    }

    #[test]
    fn test_download_url_for_mode_requires_a_url_for_symlinks() {
        let item = |item_type: &str, url: Option<&str>| -> GitHubContent {
            serde_json::from_value(serde_json::json!({
                "name": "link", "path": "ref/link", "type": item_type, "download_url": url
            }))
            .unwrap()
        };
        let url = Some("https://example.com/link");

        for item_type in ["file", "symlink"] {
            let link = item(item_type, url);
            assert_eq!(link.download_url_for_mode(Some("120000")).unwrap(), url);
        }
        assert!(item("file", None)
            .download_url_for_mode(Some("120000"))
            .is_err());
        assert_eq!(
            item("file", url)
                .download_url_for_mode(Some("100644"))
                .unwrap(),
            url
        );
        assert_eq!(item("dir", None).download_url_for_mode(None).unwrap(), None);
    }

    #[cfg(unix)]
    #[test]
    fn test_downloaded_relative_symlink_preserves_target_bytes() {
        let temp_dir = TempDir::new().unwrap();
        let path = temp_dir.path().join("link");
        let target = b"././target \n";
        fs::write(temp_dir.path().join("target \n"), b"contents").unwrap();

        InitCommand::write_downloaded_file(&path, target, Some("120000"), temp_dir.path(), false)
            .unwrap();

        assert_eq!(
            fs::read_link(&path).unwrap().as_os_str().as_encoded_bytes(),
            target
        );
        assert_eq!(fs::read(&path).unwrap(), b"contents");
    }

    #[cfg(unix)]
    #[test]
    fn test_downloaded_dangling_symlink_replaces_file() {
        let temp_dir = TempDir::new().unwrap();
        let path = temp_dir.path().join("link");
        let target = b"missing-\xff";
        fs::write(&path, b"old contents").unwrap();

        InitCommand::write_downloaded_file(&path, target, Some("120000"), temp_dir.path(), false)
            .unwrap();

        assert_eq!(
            fs::read_link(&path).unwrap().as_os_str().as_encoded_bytes(),
            target
        );
        assert!(!path.exists());
    }

    #[cfg(unix)]
    #[test]
    fn test_downloaded_symlink_replaces_link_without_touching_target() {
        let temp_dir = TempDir::new().unwrap();
        let path = temp_dir.path().join("link");
        let target = temp_dir.path().join("original");
        fs::write(&target, b"original contents").unwrap();
        symlink(&target, &path).unwrap();

        InitCommand::write_downloaded_file(
            &path,
            b"new-target",
            Some("120000"),
            temp_dir.path(),
            false,
        )
        .unwrap();

        assert_eq!(fs::read_link(&path).unwrap(), Path::new("new-target"));
        assert_eq!(fs::read(&target).unwrap(), b"original contents");
    }

    #[test]
    fn test_downloaded_symlink_rejects_invalid_targets() {
        let temp_dir = TempDir::new().unwrap();
        let path = temp_dir.path().join("link");
        fs::write(&path, b"original").unwrap();

        for (target, message) in [
            (b"".as_slice(), "empty target"),
            (b"target\0suffix".as_slice(), "NUL byte"),
        ] {
            let err = InitCommand::write_downloaded_file(
                &path,
                target,
                Some("120000"),
                temp_dir.path(),
                false,
            )
            .unwrap_err()
            .to_string();
            assert!(err.contains(message), "{err}");
            assert!(err.contains(&*path.to_string_lossy()), "{err}");
            assert_eq!(fs::read(&path).unwrap(), b"original");
        }
    }

    #[cfg(unix)]
    #[test]
    fn test_downloaded_file_mode_controls_link_and_execute_bits() {
        let temp_dir = TempDir::new().unwrap();
        for mode in [None, Some("100644"), Some("100755"), Some("120000")] {
            let path = temp_dir.path().join(mode.unwrap_or("unknown"));
            fs::write(&path, b"original").unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();

            InitCommand::write_downloaded_file(&path, b"target", mode, temp_dir.path(), false)
                .unwrap();

            let metadata = path.symlink_metadata().unwrap();
            if mode == Some("120000") {
                assert!(metadata.file_type().is_symlink());
            } else {
                assert!(metadata.is_file());
                assert_eq!(fs::read(&path).unwrap(), b"target");
                let expected = if mode == Some("100755") { 0o750 } else { 0o640 };
                assert_eq!(metadata.permissions().mode() & 0o777, expected);
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn test_downloaded_file_and_directory_replace_existing_links() {
        let temp_dir = TempDir::new().unwrap();
        let file = temp_dir.path().join("file");
        let dir = temp_dir.path().join("dir");
        let target_file = temp_dir.path().join("target-file");
        let target_dir = temp_dir.path().join("target-dir");
        fs::write(&target_file, b"original").unwrap();
        fs::create_dir(&target_dir).unwrap();
        symlink(&target_file, &file).unwrap();
        symlink(&target_dir, &dir).unwrap();

        InitCommand::write_downloaded_file(&file, b"new file", None, temp_dir.path(), false)
            .unwrap();
        InitCommand::create_download_directory(&dir).unwrap();

        assert!(file.symlink_metadata().unwrap().is_file());
        assert!(dir.symlink_metadata().unwrap().is_dir());
        assert_eq!(fs::read(&file).unwrap(), b"new file");
        assert_eq!(fs::read(&target_file).unwrap(), b"original");
    }

    #[test]
    fn test_item_mode_trusts_the_symlink_type_without_file_modes() {
        let item = |item_type: &str| -> GitHubContent {
            serde_json::from_value(serde_json::json!({
                "name": "link", "path": "ref/link", "type": item_type
            }))
            .unwrap()
        };
        let modes = HashMap::from([("link".to_string(), "100755".to_string())]);

        assert_eq!(
            item("symlink").mode(&HashMap::new(), "link"),
            Some("120000")
        );
        assert_eq!(item("file").mode(&HashMap::new(), "link"), None);
        assert_eq!(item("file").mode(&modes, "link"), Some("100755"));
    }

    #[cfg(unix)]
    #[test]
    fn test_symlinks_are_created_only_inside_the_project() {
        let temp_dir = TempDir::new().unwrap();
        let root = temp_dir.path().join("project");

        for (link, target, kept) in [
            ("link", "file", true),
            ("link", "./dir/file", true),
            ("a/b/link", "../../file", true),
            ("a/b/link", "../c/file", true),
            ("link", "../file", false),
            ("a/b/link", "../../../file", false),
            ("a/b/link", "other/../../../file", false),
            ("link", "/etc/hosts", false),
            (".Avocado/link", "file", false),
            (".gitignore", "file", false),
            ("a/.gitignore", "file", true),
            (
                "avocado.lock.tmp",
                ".avocado/overlay-staging/rootfs/x",
                false,
            ),
        ] {
            let path = root.join(link);
            fs::create_dir_all(path.parent().unwrap()).unwrap();

            InitCommand::write_downloaded_file(
                &path,
                target.as_bytes(),
                Some("120000"),
                &root,
                false,
            )
            .unwrap();

            let metadata = path.symlink_metadata().unwrap();
            assert_eq!(metadata.is_symlink(), kept, "{link} -> {target}");
            if kept {
                assert_eq!(fs::read_link(&path).unwrap(), Path::new(target));
            } else {
                assert_eq!(fs::read(&path).unwrap(), target.as_bytes());
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn test_refused_links_listed_as_symlinks_are_skipped() {
        let temp_dir = TempDir::new().unwrap();
        let root = temp_dir.path();
        fs::write(root.join("kept"), b"mine").unwrap();
        fs::create_dir(root.join("dir")).unwrap();
        fs::write(root.join("dir/file"), b"mine").unwrap();

        // Allowed, but longer than any PATH_MAX, so creating the link fails.
        let too_long = "a".repeat(8192);

        for (link, target) in [
            ("absolute", "/usr/lib/systemd/system/foo.service"),
            ("kept", "/etc/hosts"),
            ("kept", too_long.as_str()),
            ("dir", "other"),
            (".gitignore", "other"),
        ] {
            InitCommand::write_downloaded_file(
                &root.join(link),
                target.as_bytes(),
                Some("120000"),
                root,
                true,
            )
            .unwrap();
        }

        assert!(root.join("absolute").symlink_metadata().is_err());
        assert!(root.join(".gitignore").symlink_metadata().is_err());
        assert_eq!(fs::read(root.join("kept")).unwrap(), b"mine");
        assert_eq!(fs::read(root.join("dir/file")).unwrap(), b"mine");
        assert_eq!(fs::read_dir(root).unwrap().count(), 2, "no staging left");
    }

    // Lexically `a/b/up/../..` is the project root, but `up` leads to `a`.
    #[cfg(unix)]
    #[test]
    fn test_chained_symlinks_cannot_leave_the_project() {
        let temp_dir = TempDir::new().unwrap();
        let root = temp_dir.path().join("project");
        fs::create_dir_all(root.join("a/b")).unwrap();
        let write = |link: &str, target: &[u8]| {
            InitCommand::write_downloaded_file(
                &root.join(link),
                target,
                Some("120000"),
                &root,
                false,
            )
            .unwrap()
        };

        write("a/b/up", b"../../a");
        write("a/b/out", b"up/../../outside");

        assert!(root.join("a/b/up").is_symlink());
        assert!(!root.join("a/b/out").is_symlink());
    }

    #[cfg(unix)]
    #[test]
    fn test_symlink_that_cannot_be_created_becomes_a_regular_file() {
        let temp_dir = TempDir::new().unwrap();
        let path = temp_dir.path().join("link");
        fs::write(&path, b"old").unwrap();
        // Longer than any supported PATH_MAX, so symlink() fails.
        let target = vec![b'a'; 8192];

        InitCommand::write_downloaded_file(&path, &target, Some("120000"), temp_dir.path(), false)
            .unwrap();

        assert!(path.symlink_metadata().unwrap().is_file());
        assert_eq!(fs::read(&path).unwrap(), target);
    }
}
