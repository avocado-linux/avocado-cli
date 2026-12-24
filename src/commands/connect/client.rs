use anyhow::{Context, Result};
use directories::ProjectDirs;
use serde::{Deserialize, Serialize};

use crate::utils::update_repo::TargetFileInfo;
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use thiserror::Error;

/// Typed error for part uploads so callers can distinguish expiry from real failures.
#[derive(Debug, Error)]
pub enum UploadPartError {
    #[error("presigned URL expired (HTTP {status}): {body}")]
    UrlExpired { status: u16, body: String },
    #[error("part upload failed (HTTP {status}): {body}")]
    HttpError { status: u16, body: String },
    #[error(transparent)]
    Other(#[from] anyhow::Error),
}

/// Classify an S3 error response into the appropriate `UploadPartError` variant.
///
/// S3 expiry signals:
/// - HTTP 400 + `<Code>ExpiredToken</Code>`: STS credentials used to sign the URL have expired.
/// - HTTP 403 + `<Code>RequestExpired</Code>`: presigned URL's own `X-Amz-Expires` has passed.
/// - HTTP 403 + `<Message>` containing "Request has expired": same condition, alternate wording.
///
/// All other responses (including unrelated 403s like `SignatureDoesNotMatch`) are `HttpError`.
pub(crate) fn classify_upload_part_error(status: u16, body: &str) -> UploadPartError {
    let is_expired = (status == 400 && body.contains("<Code>ExpiredToken</Code>"))
        || (status == 403 && body.contains("<Code>RequestExpired</Code>"))
        || (status == 403 && body.contains("Request has expired"));

    if is_expired {
        UploadPartError::UrlExpired {
            status,
            body: body.to_string(),
        }
    } else {
        UploadPartError::HttpError {
            status,
            body: body.to_string(),
        }
    }
}

const CONFIG_FILE: &str = "credentials.json";

// ---------------------------------------------------------------------------
// Config + Profile types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectConfig {
    pub default_profile: String,
    pub profiles: HashMap<String, Profile>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Profile {
    pub api_url: String,
    pub token: String,
    pub user: ProfileUser,
    pub created_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub organization_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfileUser {
    pub email: String,
    pub name: String,
}

impl ConnectConfig {
    /// Create a fresh config with a single profile set as default.
    pub fn new_with_profile(name: &str, profile: Profile) -> Self {
        let mut profiles = HashMap::new();
        profiles.insert(name.to_string(), profile);
        Self {
            default_profile: name.to_string(),
            profiles,
        }
    }

    /// Only the profiles for `url`, defaulting to the stored default when it
    /// is one of them. None matching is an error: falling back to another
    /// server's profile would send its token there.
    pub fn for_url(mut self, url: &str) -> Result<Self> {
        let norm = |u: &str| u.trim_end_matches('/').to_string();
        let want = norm(url);
        let default_url = self
            .profiles
            .get(&self.default_profile)
            .map(|p| p.api_url.clone());
        self.profiles.retain(|_, p| norm(&p.api_url) == want);
        if !self.profiles.contains_key(&self.default_profile) {
            let Some(name) = self.profiles.keys().min().cloned() else {
                anyhow::bail!(
                    "AVOCADO_CONNECT_URL is {url}, but no saved profile is for that server{}. \
                     Set AVOCADO_CONNECT_TOKEN too, or run 'avocado connect auth login' to log in there.",
                    default_url
                        .map(|u| format!(" (the default profile is for {u})"))
                        .unwrap_or_default()
                );
            };
            self.default_profile = name;
        }
        Ok(self)
    }

    /// Resolve a profile: explicit name > org-based lookup > default profile.
    pub fn resolve_profile<'a>(
        &'a self,
        name: Option<&'a str>,
        org_id: Option<&str>,
    ) -> Result<(&'a str, &'a Profile)> {
        // Explicit --profile flag always wins.
        if let Some(profile_name) = name {
            return match self.profiles.get(profile_name) {
                Some(p) => Ok((profile_name, p)),
                None => {
                    let available: Vec<&str> = self.profiles.keys().map(|s| s.as_str()).collect();
                    if available.is_empty() {
                        anyhow::bail!(
                            "No profiles configured. Run 'avocado connect auth login' to authenticate."
                        );
                    }
                    anyhow::bail!(
                        "Profile '{}' not found. Available profiles: {}",
                        profile_name,
                        available.join(", ")
                    );
                }
            };
        }

        // Org-based lookup: find a profile whose organization_id matches.
        if let Some(oid) = org_id {
            if let Some(found) = self.find_profile_by_org(oid) {
                return Ok(found);
            }
        }

        // Fall back to default profile.
        let profile_name = self.default_profile.as_str();
        match self.profiles.get(profile_name) {
            Some(p) => Ok((profile_name, p)),
            None => {
                let available: Vec<&str> = self.profiles.keys().map(|s| s.as_str()).collect();
                if available.is_empty() {
                    anyhow::bail!(
                        "No profiles configured. Run 'avocado connect auth login' to authenticate."
                    );
                }
                anyhow::bail!(
                    "Profile '{}' not found. Available profiles: {}",
                    profile_name,
                    available.join(", ")
                );
            }
        }
    }

    /// Find a profile whose organization_id matches the given org ID.
    pub fn find_profile_by_org<'a>(&'a self, org_id: &str) -> Option<(&'a str, &'a Profile)> {
        self.profiles
            .iter()
            .find(|(_, p)| p.organization_id.as_deref() == Some(org_id))
            .map(|(name, p)| (name.as_str(), p))
    }

    /// Insert or update a profile. It becomes the default when the default
    /// names no profile (logged out, or a file an older CLI left that way).
    pub fn upsert_profile(&mut self, name: &str, profile: Profile) {
        self.profiles.insert(name.to_string(), profile);
        if !self.profiles.contains_key(&self.default_profile) {
            self.default_profile = name.to_string();
        }
    }

    /// Remove a profile. Returns true if it existed. Removing the default
    /// hands it to the first remaining profile by name.
    pub fn remove_profile(&mut self, name: &str) -> bool {
        let removed = self.profiles.remove(name).is_some();
        if removed && self.default_profile == name {
            if let Some(next) = self.profiles.keys().min() {
                self.default_profile = next.clone();
            }
        }
        removed
    }
}

// ---------------------------------------------------------------------------
// API response types
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct MeResponse {
    pub email: String,
    pub name: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct OrgInfo {
    pub id: String,
    pub name: String,
    pub role: String,
    /// The paid extensions that the org has (for example `observability`,
    /// `logging`), from `GET /api/me`. `None` when the server does not send
    /// the list (a Connect from before the field). `Some([])` means none.
    #[serde(default)]
    pub extensions: Option<Vec<String>>,
}

/// `GET /api/me` answered with an HTTP error. Callers that must tell "the
/// server refused the token" from "the server could not be reached" downcast
/// to this type.
#[derive(Debug, Error)]
#[error("Auth check failed (HTTP {status})")]
pub struct AuthCheckFailed {
    pub status: reqwest::StatusCode,
}

#[derive(Debug, Deserialize)]
pub struct TokenInfo {
    pub name: String,
    pub organization_id: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct MeFullResponse {
    pub user: MeResponse,
    pub organizations: Vec<OrgInfo>,
    pub token: Option<TokenInfo>,
}

// ---------------------------------------------------------------------------
// TUF server key response types
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct ServerKeyResponse {
    pub public_key_hex: String,
    pub keyid: String,
}

#[derive(Debug, Deserialize)]
struct ServerKeyWrapper {
    data: ServerKeyResponse,
}

// ---------------------------------------------------------------------------
// Connect signing types
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct SignForDeployResponse {
    pub targets_json: String,
    pub snapshot_json: String,
    pub timestamp_json: String,
    pub delegated_targets_json: String,
}

#[derive(Debug, Deserialize)]
struct SignForDeployWrapper {
    data: SignForDeployResponse,
}

// ---------------------------------------------------------------------------
// Resource listing response types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize)]
pub struct ProjectInfo {
    pub id: String,
    pub name: String,
}

#[derive(Debug, Clone, Deserialize)]
#[allow(dead_code)]
pub struct DeviceInfo {
    pub id: String,
    #[serde(default)]
    pub name: Option<String>,
    pub identifier: String,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub cohort_id: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[allow(dead_code)]
pub struct ReclaimRequestDevice {
    pub id: String,
    #[serde(default)]
    pub name: Option<String>,
    pub identifier: String,
    #[serde(default)]
    pub status: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[allow(dead_code)]
pub struct ReclaimRequest {
    pub id: String,
    pub device_id: String,
    #[serde(default)]
    pub device: Option<ReclaimRequestDevice>,
    pub status: String,
    #[serde(default)]
    pub requested_fingerprint: Option<String>,
    #[serde(default)]
    pub requested_at: Option<String>,
    #[serde(default)]
    pub resolved_at: Option<String>,
    #[serde(default)]
    pub expires_at: Option<String>,
    #[serde(default)]
    pub request_ip: Option<String>,
    #[serde(default)]
    pub request_user_agent: Option<String>,
    #[serde(default)]
    pub denied_reason: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CohortInfo {
    pub id: String,
    pub name: String,
}

#[derive(Debug, Clone, Deserialize)]
#[allow(dead_code)]
pub struct ClaimTokenInfo {
    pub id: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub token: Option<String>,
    #[serde(default)]
    pub cohort_id: Option<String>,
    #[serde(default)]
    pub max_uses: Option<i64>,
    #[serde(default)]
    pub expires_at: Option<String>,
    /// `"vm"` for a VM claim token; absent on servers without VM claims.
    #[serde(default)]
    pub kind: Option<String>,
}

// ---------------------------------------------------------------------------
// Resource CRUD request types
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize)]
pub struct CreateProjectRequest {
    pub project: CreateProjectParams,
}

#[derive(Debug, Serialize)]
pub struct CreateProjectParams {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct CreateDeviceRequest {
    pub device: CreateDeviceParams,
}

#[derive(Debug, Serialize)]
pub struct CreateDeviceParams {
    pub name: String,
    pub identifier: String,
}

#[derive(Debug, Serialize)]
pub struct CreateCohortRequest {
    pub cohort: CreateCohortParams,
}

#[derive(Debug, Serialize)]
pub struct CreateCohortParams {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct CreateClaimTokenRequest {
    pub claim_token: CreateClaimTokenParams,
}

#[derive(Debug, Serialize)]
pub struct CreateClaimTokenParams {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cohort_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_uses: Option<i64>,
    /// Set to a far-future date for no expiration. When omitted, Connect sets
    /// the expiry to 1 year after creation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    /// `"vm"` for an Avocado VM hub; omitted for ordinary devices.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
}

// ---------------------------------------------------------------------------
// Deployment types
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize)]
pub struct CreateDeploymentRequest {
    pub deployment: CreateDeploymentParams,
}

#[derive(Debug, Serialize)]
pub struct CreateDeploymentParams {
    pub name: String,
    pub cohort_id: String,
    pub runtime_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub filter_tags: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[allow(dead_code)]
pub struct DeploymentInfo {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    pub status: String,
    pub cohort_id: String,
    pub runtime_id: String,
    #[serde(default)]
    pub filter_tags: Option<Vec<String>>,
    #[serde(default)]
    pub is_targeted: bool,
}

#[derive(Debug, Serialize)]
pub struct UpdateDeploymentRequest {
    pub deployment: UpdateDeploymentParams,
}

#[derive(Debug, Serialize)]
pub struct UpdateDeploymentParams {
    pub status: String,
}

#[derive(Debug, Clone, Deserialize)]
#[allow(dead_code)]
pub struct RuntimeListItem {
    #[serde(default)]
    pub sbom_state: Option<String>,
    pub id: String,
    pub version: String,
    #[serde(default)]
    pub build_id: Option<String>,
    #[serde(default)]
    pub display_version: Option<String>,
    pub status: String,
}

// ---------------------------------------------------------------------------
// Runtime upload request types
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize)]
pub struct CreateRuntimeRequest {
    pub runtime: RuntimeParams,
}

#[derive(Debug, Serialize)]
pub struct RuntimeParams {
    pub version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub build_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manifest: Option<serde_json::Value>,
    pub artifacts: Vec<ArtifactParam>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delegated_targets_json: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_key_hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_keyid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub config: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lockfile: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ArtifactParam {
    pub image_id: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub part_size: u64,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub part_checksums: Vec<String>,
    /// Absent, never `null`, when the image has no SBOM: a server that does
    /// not read it sees today's request unchanged.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sbom: Option<SbomDeclaration>,
}

/// What the create request says about the SBOM fragment the CLI will PUT for
/// an image. `digest` is sha256 hex over the exact bytes sent.
#[derive(Debug, Clone, Serialize)]
pub struct SbomDeclaration {
    pub digest: String,
    pub size_bytes: u64,
}

#[derive(Debug, Serialize)]
pub struct CompleteRuntimeRequest {
    pub parts: Vec<BlobParts>,
}

#[derive(Debug, Serialize)]
pub struct BlobParts {
    pub image_id: String,
    pub parts: Vec<CompletedPart>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct CompletedPart {
    pub part_number: u64,
    pub etag: String,
    pub checksum_sha256: String,
}

// ---------------------------------------------------------------------------
// Runtime upload response types
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct CreateRuntimeResponse {
    pub data: RuntimeCreateData,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
pub struct RuntimeCreateData {
    #[serde(default)]
    pub sbom: Option<serde_json::Value>,
    pub id: String,
    pub version: String,
    pub status: String,
    #[serde(default)]
    pub artifacts: Vec<ArtifactUploadSpec>,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
pub struct ArtifactUploadSpec {
    pub image_id: String,
    pub upload_id: Option<String>,
    #[serde(default)]
    pub parts: Vec<PartSpec>,
    /// Present only when the artifact declared an SBOM and the server has no
    /// indexed fragment for the image. Independent of `parts`: an image whose
    /// bytes are already stored can still be owed its fragment.
    #[serde(default)]
    pub sbom_upload_url: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PartSpec {
    pub part_number: u64,
    pub upload_url: String,
}

#[derive(Debug, Deserialize)]
struct CompleteRuntimeResponse {
    pub data: RuntimeSummary,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
pub struct RuntimeSummary {
    pub id: String,
    pub version: String,
    pub status: String,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct UploadUrlsResponse {
    data: UploadUrlsData,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
pub struct UploadUrlsData {
    pub image_id: String,
    #[serde(default)]
    pub parts: Vec<PartSpec>,
    #[serde(default)]
    pub sbom_upload_url: Option<String>,
}

// ---------------------------------------------------------------------------
// Container interchange types (for in-container upload flow)
// ---------------------------------------------------------------------------

/// Phase A output: metadata collected inside the container via discovery script.
#[derive(Debug, Deserialize)]
pub struct ContainerDiscoveryResult {
    pub manifest: serde_json::Value,
    pub artifacts: Vec<ContainerArtifactInfo>,
    pub delegation: Option<ContainerDelegationInfo>,
}

#[derive(Debug, Deserialize)]
pub struct ContainerArtifactInfo {
    pub image_id: String,
    /// Friendly display name (e.g. "avocado-ext-connect" or "os-bundle").
    pub name: String,
    pub size_bytes: u64,
    pub sha256: String,
    /// Base64-encoded SHA-256 checksums per 50 MiB part, indexed by part number - 1.
    #[serde(default)]
    pub part_checksums: Vec<String>,
    /// Absolute path inside the container (e.g. /opt/_avocado/.../images/UUID.raw)
    pub container_path: String,
}

#[derive(Debug, Deserialize)]
pub struct ContainerDelegationInfo {
    pub delegated_targets_json: String,
    pub content_key_hex: String,
    pub content_keyid: String,
}

// ---------------------------------------------------------------------------
// Config file I/O
// ---------------------------------------------------------------------------

/// Get the avocado-connect config directory path.
fn get_config_dir() -> Result<PathBuf> {
    let proj_dirs = ProjectDirs::from("", "", "avocado-connect")
        .context("Could not determine config directory")?;
    Ok(proj_dirs.config_dir().to_path_buf())
}

fn get_config_path() -> Result<PathBuf> {
    Ok(get_config_dir()?.join(CONFIG_FILE))
}

/// The profile name `AVOCADO_CONNECT_TOKEN` stands in as.
pub const ENV_PROFILE: &str = "AVOCADO_CONNECT_TOKEN";

/// The config a command authenticates with. `AVOCADO_CONNECT_TOKEN`, when
/// set, replaces the stored profiles (at `AVOCADO_CONNECT_URL`, else
/// <https://connect.peridio.com>), as it does for feeds, so CI needs no
/// `credentials.json`. Commands that write profiles back read
/// [`load_stored_config`] instead, so the env token is never saved.
///
/// `AVOCADO_CONNECT_URL` alone never mixes servers: only the stored profiles
/// for that URL are used (see [`ConnectConfig::for_url`]).
pub fn load_config() -> Result<Option<ConnectConfig>> {
    match std::env::var("AVOCADO_CONNECT_TOKEN") {
        Ok(token) if !token.is_empty() => Ok(Some(ConnectConfig::new_with_profile(
            ENV_PROFILE,
            Profile {
                api_url: std::env::var("AVOCADO_CONNECT_URL")
                    .unwrap_or_else(|_| "https://connect.peridio.com".to_string()),
                token,
                user: ProfileUser {
                    email: String::new(),
                    name: ENV_PROFILE.to_string(),
                },
                created_at: String::new(),
                organization_id: None,
            },
        ))),
        _ => match std::env::var("AVOCADO_CONNECT_URL") {
            Ok(url) if !url.is_empty() => {
                load_stored_config()?.map(|c| c.for_url(&url)).transpose()
            }
            _ => load_stored_config(),
        },
    }
}

/// Load the stored profiles from disk.
pub fn load_stored_config() -> Result<Option<ConnectConfig>> {
    let path = get_config_path()?;
    if !path.exists() {
        return Ok(None);
    }
    let contents = fs::read_to_string(&path)
        .with_context(|| format!("Failed to read config: {}", path.display()))?;
    let config: ConnectConfig =
        serde_json::from_str(&contents).with_context(|| "Failed to parse config file")?;
    Ok(Some(config))
}

/// Save the full config to disk, readable by its owner only: it holds API
/// tokens. A file or directory left looser by an older CLI is tightened.
pub fn save_config(config: &ConnectConfig) -> Result<()> {
    let dir = get_config_dir()?;
    fs::create_dir_all(&dir)
        .with_context(|| format!("Failed to create directory: {}", dir.display()))?;
    let path = dir.join(CONFIG_FILE);
    let json = serde_json::to_string_pretty(config)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))
            .with_context(|| format!("Failed to restrict directory: {}", dir.display()))?;
        // Tighten before writing, so the new tokens never sit in a 0644 file.
        if path.exists() {
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
                .with_context(|| format!("Failed to restrict config: {}", path.display()))?;
        }
        use std::io::Write;
        fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&path)
            .and_then(|mut f| f.write_all(json.as_bytes()))
            .with_context(|| format!("Failed to write config: {}", path.display()))?;
    }
    #[cfg(not(unix))]
    fs::write(&path, json)
        .with_context(|| format!("Failed to write config: {}", path.display()))?;
    Ok(())
}

/// Delete the config file entirely.
pub fn delete_config_file() -> Result<bool> {
    let path = get_config_path()?;
    if path.exists() {
        fs::remove_file(&path)?;
        Ok(true)
    } else {
        Ok(false)
    }
}

// ---------------------------------------------------------------------------
// HTTP clients
// ---------------------------------------------------------------------------

/// HTTP client for the Connect platform (Bearer token auth).
#[derive(Clone)]
pub struct ConnectClient {
    http: reqwest::Client,
    pub api_url: String,
    token: String,
}

impl ConnectClient {
    /// Create a client from a profile.
    pub fn from_profile(profile: &Profile) -> Result<Self> {
        let http = reqwest::ClientBuilder::new()
            .use_rustls_tls()
            .build()
            .context("Failed to build HTTP client")?;
        Ok(Self {
            http,
            api_url: profile.api_url.clone(),
            token: profile.token.clone(),
        })
    }

    /// Fetch full user info including organizations from GET /api/me.
    pub async fn get_me_full(&self) -> Result<MeFullResponse> {
        let res = self
            .http
            .get(format!("{}/api/me", self.api_url))
            .header("authorization", format!("Bearer {}", self.token))
            .send()
            .await
            .context("Failed to connect to API")?;

        if !res.status().is_success() {
            return Err(AuthCheckFailed {
                status: res.status(),
            }
            .into());
        }

        let body: serde_json::Value = res.json().await?;
        let data = body.get("data").context("Response missing data")?;

        let user_val = data
            .get("user")
            .cloned()
            .context("Response missing data.user")?;
        let user: MeResponse = serde_json::from_value(user_val)?;

        let orgs_val = data
            .get("organizations")
            .cloned()
            .unwrap_or_else(|| serde_json::Value::Array(vec![]));
        let organizations: Vec<OrgInfo> = serde_json::from_value(orgs_val)?;

        let token = match data.get("token") {
            Some(t) if !t.is_null() => Some(serde_json::from_value::<TokenInfo>(t.clone())?),
            _ => None,
        };

        Ok(MeFullResponse {
            user,
            organizations,
            token,
        })
    }

    /// Create an org-scoped API token.  Returns (token_string, organization_id).
    pub async fn create_org_token(&self, org_id: &str, name: &str) -> Result<(String, String)> {
        let url = format!("{}/api/orgs/{}/api-tokens", self.api_url, org_id);

        let res = self
            .http
            .post(&url)
            .header("authorization", format!("Bearer {}", self.token))
            .json(&serde_json::json!({ "api_token": { "name": name } }))
            .send()
            .await
            .context("Failed to create org-scoped token")?;

        let status = res.status();
        if !status.is_success() {
            let body = res.text().await.unwrap_or_default();
            anyhow::bail!("Failed to create org-scoped token (HTTP {status}): {body}");
        }

        let body: serde_json::Value = res.json().await?;
        let token_str = body["data"]["token"]["token"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("no token in create-org-token response"))?
            .to_string();
        let token_org_id = body["data"]["token"]["organization_id"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("no organization_id in create-org-token response"))?
            .to_string();

        Ok((token_str, token_org_id))
    }

    /// List projects for an organization.
    pub async fn list_projects(&self, org: &str) -> Result<Vec<ProjectInfo>> {
        let url = format!("{}/api/orgs/{}/projects", self.api_url, org);

        let res = self
            .http
            .get(&url)
            .header("authorization", format!("Bearer {}", self.token))
            .send()
            .await
            .context("Failed to list projects")?;

        let status = res.status();
        if !status.is_success() {
            let body = res.text().await.unwrap_or_default();
            anyhow::bail!("Failed to list projects (HTTP {status}): {body}");
        }

        let body: serde_json::Value = res.json().await?;
        let data = body
            .get("data")
            .cloned()
            .unwrap_or_else(|| serde_json::Value::Array(vec![]));
        let projects: Vec<ProjectInfo> = serde_json::from_value(data)?;
        Ok(projects)
    }

    /// List devices for an organization.
    pub async fn list_devices(&self, org: &str) -> Result<Vec<DeviceInfo>> {
        let url = format!("{}/api/orgs/{}/devices", self.api_url, org);

        let res = self
            .http
            .get(&url)
            .header("authorization", format!("Bearer {}", self.token))
            .send()
            .await
            .context("Failed to list devices")?;

        let status = res.status();
        if !status.is_success() {
            let body = res.text().await.unwrap_or_default();
            anyhow::bail!("Failed to list devices (HTTP {status}): {body}");
        }

        let body: serde_json::Value = res.json().await?;
        let data = body
            .get("data")
            .cloned()
            .unwrap_or_else(|| serde_json::Value::Array(vec![]));
        let devices: Vec<DeviceInfo> = serde_json::from_value(data)?;
        Ok(devices)
    }

    /// List cohorts for an organization's project.
    pub async fn list_cohorts(&self, org: &str, project: &str) -> Result<Vec<CohortInfo>> {
        let url = format!(
            "{}/api/orgs/{}/projects/{}/cohorts",
            self.api_url, org, project
        );

        let res = self
            .http
            .get(&url)
            .header("authorization", format!("Bearer {}", self.token))
            .send()
            .await
            .context("Failed to list cohorts")?;

        let status = res.status();
        if !status.is_success() {
            let body = res.text().await.unwrap_or_default();
            anyhow::bail!("Failed to list cohorts (HTTP {status}): {body}");
        }

        let body: serde_json::Value = res.json().await?;
        let data = body
            .get("data")
            .cloned()
            .unwrap_or_else(|| serde_json::Value::Array(vec![]));
        let cohorts: Vec<CohortInfo> = serde_json::from_value(data)?;
        Ok(cohorts)
    }

    /// List claim tokens for an organization.
    pub async fn list_claim_tokens(&self, org: &str) -> Result<Vec<ClaimTokenInfo>> {
        let url = format!("{}/api/orgs/{}/claim_tokens", self.api_url, org);

        let res = self
            .http
            .get(&url)
            .header("authorization", format!("Bearer {}", self.token))
            .send()
            .await
            .context("Failed to list claim tokens")?;

        let status = res.status();
        if !status.is_success() {
            let body = res.text().await.unwrap_or_default();
            anyhow::bail!("Failed to list claim tokens (HTTP {status}): {body}");
        }

        let body: serde_json::Value = res.json().await?;
        let data = body
            .get("data")
            .cloned()
            .unwrap_or_else(|| serde_json::Value::Array(vec![]));
        let tokens: Vec<ClaimTokenInfo> = serde_json::from_value(data)?;
        Ok(tokens)
    }

    // -----------------------------------------------------------------------
    // Resource create/delete methods
    // -----------------------------------------------------------------------

    /// Create a project in an organization.
    pub async fn create_project(
        &self,
        org: &str,
        req: &CreateProjectRequest,
    ) -> Result<ProjectInfo> {
        let url = format!("{}/api/orgs/{}/projects", self.api_url, org);

        let res = self
            .http
            .post(&url)
            .header("authorization", format!("Bearer {}", self.token))
            .json(req)
            .send()
            .await
            .context("Failed to create project")?;

        let status = res.status();
        if !status.is_success() {
            let body = res.text().await.unwrap_or_default();
            anyhow::bail!("Failed to create project (HTTP {status}): {body}");
        }

        let body: serde_json::Value = res.json().await?;
        let data = body.get("data").cloned().context("Response missing data")?;
        let project: ProjectInfo = serde_json::from_value(data)?;
        Ok(project)
    }

    /// Delete a project.
    pub async fn delete_project(&self, org: &str, project_id: &str) -> Result<()> {
        let url = format!("{}/api/orgs/{}/projects/{}", self.api_url, org, project_id);

        let res = self
            .http
            .delete(&url)
            .header("authorization", format!("Bearer {}", self.token))
            .send()
            .await
            .context("Failed to delete project")?;

        let status = res.status();
        if !status.is_success() {
            let body = res.text().await.unwrap_or_default();
            anyhow::bail!("Failed to delete project (HTTP {status}): {body}");
        }

        Ok(())
    }

    /// Create a device in an organization.
    pub async fn create_device(&self, org: &str, req: &CreateDeviceRequest) -> Result<DeviceInfo> {
        let url = format!("{}/api/orgs/{}/devices", self.api_url, org);

        let res = self
            .http
            .post(&url)
            .header("authorization", format!("Bearer {}", self.token))
            .json(req)
            .send()
            .await
            .context("Failed to create device")?;

        let status = res.status();
        if !status.is_success() {
            let body = res.text().await.unwrap_or_default();
            anyhow::bail!("Failed to create device (HTTP {status}): {body}");
        }

        let body: serde_json::Value = res.json().await?;
        let data = body.get("data").cloned().context("Response missing data")?;
        let device: DeviceInfo = serde_json::from_value(data)?;
        Ok(device)
    }

    /// Delete a device.
    pub async fn delete_device(&self, org: &str, device_id: &str) -> Result<()> {
        let url = format!("{}/api/orgs/{}/devices/{}", self.api_url, org, device_id);

        let res = self
            .http
            .delete(&url)
            .header("authorization", format!("Bearer {}", self.token))
            .send()
            .await
            .context("Failed to delete device")?;

        let status = res.status();
        if !status.is_success() {
            let body = res.text().await.unwrap_or_default();
            anyhow::bail!("Failed to delete device (HTTP {status}): {body}");
        }

        Ok(())
    }

    /// List device reclaim requests for an organization, optionally filtered by status.
    pub async fn list_reclaim_requests(
        &self,
        org: &str,
        status: Option<&str>,
        device_id: Option<&str>,
    ) -> Result<Vec<ReclaimRequest>> {
        let mut url = format!("{}/api/orgs/{}/reclaim-requests", self.api_url, org);

        // Manual query-string construction is safe here because both filter
        // values are validated at the clap layer before reaching this method:
        //   * `status` is a `ReclaimStatusFilter::as_str()` mapping (always a
        //     known short lowercase ASCII identifier).
        //   * `device_id` passed clap's `parse_uuid` value_parser, which
        //     accepts only canonical-hyphenated UUID strings (`Uuid::parse_str`).
        // Neither shape can contain `&`, `?`, `#`, `=`, or `%`, so URL
        // encoding is unnecessary. The server still validates both
        // independently as defense-in-depth.
        let mut sep = '?';
        if let Some(s) = status {
            url.push_str(&format!("{sep}status={s}"));
            sep = '&';
        }
        if let Some(d) = device_id {
            url.push_str(&format!("{sep}device_id={d}"));
        }

        let res = self
            .http
            .get(&url)
            .header("authorization", format!("Bearer {}", self.token))
            .send()
            .await
            .context("Failed to list reclaim requests")?;

        let http_status = res.status();
        if !http_status.is_success() {
            let body = res.text().await.unwrap_or_default();
            let msg = format_reclaim_error(http_status, &body);
            anyhow::bail!("Failed to list reclaim requests: {msg}");
        }

        let body: serde_json::Value = res.json().await?;
        let data = body
            .get("data")
            .cloned()
            .unwrap_or_else(|| serde_json::Value::Array(vec![]));
        let requests: Vec<ReclaimRequest> = serde_json::from_value(data)?;
        Ok(requests)
    }

    /// Approve a pending reclaim request.
    pub async fn approve_reclaim_request(&self, org: &str, id: &str) -> Result<ReclaimRequest> {
        let url = format!(
            "{}/api/orgs/{}/reclaim-requests/{}/approve",
            self.api_url, org, id
        );

        let res = self
            .http
            .post(&url)
            .header("authorization", format!("Bearer {}", self.token))
            .send()
            .await
            .context("Failed to approve reclaim request")?;

        parse_reclaim_response(res, "approve").await
    }

    /// Deny a pending reclaim request, with an optional reason.
    pub async fn deny_reclaim_request(
        &self,
        org: &str,
        id: &str,
        reason: Option<&str>,
    ) -> Result<ReclaimRequest> {
        let url = format!(
            "{}/api/orgs/{}/reclaim-requests/{}/deny",
            self.api_url, org, id
        );

        let mut req = self
            .http
            .post(&url)
            .header("authorization", format!("Bearer {}", self.token));
        if let Some(r) = reason {
            req = req.json(&serde_json::json!({ "reason": r }));
        }

        let res = req.send().await.context("Failed to deny reclaim request")?;

        parse_reclaim_response(res, "deny").await
    }

    /// Delete a denied reclaim request.
    pub async fn delete_reclaim_request(&self, org: &str, id: &str) -> Result<()> {
        let url = format!("{}/api/orgs/{}/reclaim-requests/{}", self.api_url, org, id);

        let res = self
            .http
            .delete(&url)
            .header("authorization", format!("Bearer {}", self.token))
            .send()
            .await
            .context("Failed to delete reclaim request")?;

        let http_status = res.status();
        if !http_status.is_success() {
            let body = res.text().await.unwrap_or_default();
            let msg = format_reclaim_error(http_status, &body);
            anyhow::bail!("{msg}");
        }

        Ok(())
    }

    /// Create a cohort in a project.
    pub async fn create_cohort(
        &self,
        org: &str,
        project: &str,
        req: &CreateCohortRequest,
    ) -> Result<CohortInfo> {
        let url = format!(
            "{}/api/orgs/{}/projects/{}/cohorts",
            self.api_url, org, project
        );

        let res = self
            .http
            .post(&url)
            .header("authorization", format!("Bearer {}", self.token))
            .json(req)
            .send()
            .await
            .context("Failed to create cohort")?;

        let status = res.status();
        if !status.is_success() {
            let body = res.text().await.unwrap_or_default();
            anyhow::bail!("Failed to create cohort (HTTP {status}): {body}");
        }

        let body: serde_json::Value = res.json().await?;
        let data = body.get("data").cloned().context("Response missing data")?;
        let cohort: CohortInfo = serde_json::from_value(data)?;
        Ok(cohort)
    }

    /// Delete a cohort.
    pub async fn delete_cohort(&self, org: &str, project: &str, cohort_id: &str) -> Result<()> {
        let url = format!(
            "{}/api/orgs/{}/projects/{}/cohorts/{}",
            self.api_url, org, project, cohort_id
        );

        let res = self
            .http
            .delete(&url)
            .header("authorization", format!("Bearer {}", self.token))
            .send()
            .await
            .context("Failed to delete cohort")?;

        let status = res.status();
        if !status.is_success() {
            let body = res.text().await.unwrap_or_default();
            anyhow::bail!("Failed to delete cohort (HTTP {status}): {body}");
        }

        Ok(())
    }

    /// Create a claim token.
    pub async fn create_claim_token(
        &self,
        org: &str,
        req: &CreateClaimTokenRequest,
    ) -> Result<ClaimTokenInfo> {
        let url = format!("{}/api/orgs/{}/claim_tokens", self.api_url, org);

        let res = self
            .http
            .post(&url)
            .header("authorization", format!("Bearer {}", self.token))
            .json(req)
            .send()
            .await
            .context("Failed to create claim token")?;

        let status = res.status();
        if !status.is_success() {
            let body = res.text().await.unwrap_or_default();
            anyhow::bail!("Failed to create claim token (HTTP {status}): {body}");
        }

        let body: serde_json::Value = res.json().await?;
        let data = body.get("data").cloned().context("Response missing data")?;
        let token: ClaimTokenInfo = serde_json::from_value(data)?;
        Ok(token)
    }

    /// Delete a claim token.
    pub async fn delete_claim_token(&self, org: &str, token_id: &str) -> Result<()> {
        let url = format!(
            "{}/api/orgs/{}/claim_tokens/{}",
            self.api_url, org, token_id
        );

        let res = self
            .http
            .delete(&url)
            .header("authorization", format!("Bearer {}", self.token))
            .send()
            .await
            .context("Failed to delete claim token")?;

        let status = res.status();
        if !status.is_success() {
            let body = res.text().await.unwrap_or_default();
            anyhow::bail!("Failed to delete claim token (HTTP {status}): {body}");
        }

        Ok(())
    }

    /// Step 1: Create a runtime record with artifact metadata.
    /// Returns upload specs with presigned URLs for each artifact.
    pub async fn create_runtime(
        &self,
        org: &str,
        project_id: &str,
        req: &CreateRuntimeRequest,
    ) -> Result<RuntimeCreateData> {
        let url = format!(
            "{}/api/orgs/{}/projects/{}/runtimes",
            self.api_url, org, project_id
        );

        let res = self
            .http
            .post(&url)
            .header("authorization", format!("Bearer {}", self.token))
            .json(req)
            .send()
            .await
            .context("Failed to create runtime")?;

        let status = res.status();
        if !status.is_success() {
            let body = res.text().await.unwrap_or_default();
            anyhow::bail!("Failed to create runtime (HTTP {status}): {body}");
        }

        let resp: CreateRuntimeResponse = res.json().await?;
        Ok(resp.data)
    }

    /// Step 2: Upload a single part to a presigned S3 URL.
    /// Returns the ETag from the response headers.
    /// Returns `UploadPartError::UrlExpired` when S3 responds with an expired-token error
    /// (HTTP 400 with `<Code>ExpiredToken</Code>` or HTTP 403), so callers can refresh
    /// presigned URLs and retry rather than treating it as a hard failure.
    pub async fn upload_part(
        &self,
        presigned_url: &str,
        body: Vec<u8>,
        checksum_sha256: &str,
    ) -> Result<String, UploadPartError> {
        self.upload_part_with_progress(presigned_url, body, checksum_sha256, None)
            .await
    }

    /// Upload a single part with optional real-time progress tracking.
    /// The progress bar is incremented as bytes are sent.
    pub async fn upload_part_with_progress(
        &self,
        presigned_url: &str,
        body: Vec<u8>,
        checksum_sha256: &str,
        progress: Option<&indicatif::ProgressBar>,
    ) -> Result<String, UploadPartError> {
        let body_len = body.len();

        let res = if let Some(pb) = progress {
            // Wrap body in a streaming reader that reports progress
            let pb = pb.clone();
            let stream = futures_util::stream::unfold(
                (std::io::Cursor::new(body), pb, 0usize),
                |(mut cursor, pb, sent)| async move {
                    use std::io::Read;
                    let mut buf = vec![0u8; 64 * 1024]; // 64KB chunks for smooth progress
                    match cursor.read(&mut buf) {
                        Ok(0) => None,
                        Ok(n) => {
                            buf.truncate(n);
                            pb.inc(n as u64);
                            Some((
                                Ok::<_, std::io::Error>(bytes::Bytes::from(buf)),
                                (cursor, pb, sent + n),
                            ))
                        }
                        Err(e) => Some((Err(e), (cursor, pb, sent))),
                    }
                },
            );
            self.http
                .put(presigned_url)
                .header("content-length", body_len)
                .header("x-amz-checksum-sha256", checksum_sha256)
                .body(reqwest::Body::wrap_stream(stream))
                .send()
                .await
                .map_err(|e| {
                    UploadPartError::Other(anyhow::anyhow!("Failed to upload part: {e}"))
                })?
        } else {
            self.http
                .put(presigned_url)
                .header("x-amz-checksum-sha256", checksum_sha256)
                .body(body)
                .send()
                .await
                .map_err(|e| {
                    UploadPartError::Other(anyhow::anyhow!("Failed to upload part: {e}"))
                })?
        };

        let status = res.status();
        if !status.is_success() {
            let status_u16 = status.as_u16();
            let body = res.text().await.unwrap_or_default();
            return Err(classify_upload_part_error(status_u16, &body));
        }

        let etag = res
            .headers()
            .get("etag")
            .ok_or_else(|| {
                UploadPartError::Other(anyhow::anyhow!("S3 response missing ETag header"))
            })?
            .to_str()
            .map_err(|e| UploadPartError::Other(anyhow::anyhow!("Invalid ETag header: {e}")))?
            .to_string();

        Ok(etag)
    }

    /// A JSON request to `{api_url}{path}`; returns the response body.
    pub async fn json(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<&serde_json::Value>,
    ) -> Result<serde_json::Value> {
        let mut req = self
            .http
            .request(method.clone(), format!("{}{path}", self.api_url))
            .header("authorization", format!("Bearer {}", self.token));
        if let Some(b) = body {
            req = req.json(b);
        }
        let res = req
            .send()
            .await
            .with_context(|| format!("{method} {path}"))?;
        let status = res.status();
        let text = res.text().await.unwrap_or_default();
        if !status.is_success() {
            anyhow::bail!("{method} {path} failed (HTTP {status}): {text}");
        }
        Ok(serde_json::from_str(&text).unwrap_or(serde_json::Value::Null))
    }

    /// Step 3: Complete the runtime upload (finalize all multipart uploads).
    pub async fn complete_runtime(
        &self,
        org: &str,
        project_id: &str,
        runtime_id: &str,
        req: &CompleteRuntimeRequest,
    ) -> Result<RuntimeSummary> {
        let url = format!(
            "{}/api/orgs/{}/projects/{}/runtimes/{}/complete",
            self.api_url, org, project_id, runtime_id
        );

        let res = self
            .http
            .post(&url)
            .header("authorization", format!("Bearer {}", self.token))
            .json(req)
            .send()
            .await
            .context("Failed to complete runtime upload")?;

        let status = res.status();
        if !status.is_success() {
            let body = res.text().await.unwrap_or_default();
            anyhow::bail!("Failed to complete runtime (HTTP {status}): {body}");
        }

        let resp: CompleteRuntimeResponse = res.json().await?;
        Ok(resp.data)
    }

    /// Publish a draft runtime (draft → published).
    pub async fn publish_runtime(
        &self,
        org: &str,
        project_id: &str,
        runtime_id: &str,
    ) -> Result<RuntimeSummary> {
        let url = format!(
            "{}/api/orgs/{}/projects/{}/runtimes/{}",
            self.api_url, org, project_id, runtime_id
        );

        let body = serde_json::json!({
            "runtime": { "status": "published" }
        });

        let res = self
            .http
            .put(&url)
            .header("authorization", format!("Bearer {}", self.token))
            .json(&body)
            .send()
            .await
            .context("Failed to publish runtime")?;

        let status = res.status();
        if !status.is_success() {
            let body = res.text().await.unwrap_or_default();
            anyhow::bail!("Failed to publish runtime (HTTP {status}): {body}");
        }

        let resp: CompleteRuntimeResponse = res.json().await?;
        Ok(resp.data)
    }

    /// PUT an image's SBOM fragment to its presigned URL. Same expiry
    /// classification as `upload_part`, so a caller can refresh and retry.
    pub async fn upload_sbom_fragment(
        &self,
        presigned_url: &str,
        body: Vec<u8>,
    ) -> Result<(), UploadPartError> {
        let res = self
            .http
            .put(presigned_url)
            .header("content-type", "application/json")
            .body(body)
            .send()
            .await
            .map_err(|e| {
                UploadPartError::Other(anyhow::anyhow!("Failed to upload SBOM fragment: {e}"))
            })?;

        let status = res.status();
        if !status.is_success() {
            let body = res.text().await.unwrap_or_default();
            return Err(classify_upload_part_error(status.as_u16(), &body));
        }
        Ok(())
    }

    /// Re-fetch presigned URLs for an artifact (crash recovery).
    pub async fn get_upload_urls(
        &self,
        org: &str,
        project_id: &str,
        runtime_id: &str,
        image_id: &str,
    ) -> Result<UploadUrlsData> {
        let url = format!(
            "{}/api/orgs/{}/projects/{}/runtimes/{}/artifacts/{}/upload-urls",
            self.api_url, org, project_id, runtime_id, image_id
        );

        let res = self
            .http
            .get(&url)
            .header("authorization", format!("Bearer {}", self.token))
            .send()
            .await
            .context("Failed to get upload URLs")?;

        let status = res.status();
        if !status.is_success() {
            let body = res.text().await.unwrap_or_default();
            anyhow::bail!("Failed to get upload URLs (HTTP {status}): {body}");
        }

        let resp: UploadUrlsResponse = res.json().await?;
        Ok(resp.data)
    }

    /// Fetch the org's TUF server signing public key.
    pub async fn get_tuf_server_key(&self, org: &str) -> Result<ServerKeyResponse> {
        let url = format!("{}/api/orgs/{}/signing/server-key", self.api_url, org);

        let res = self
            .http
            .get(&url)
            .header("authorization", format!("Bearer {}", self.token))
            .send()
            .await
            .context("Failed to fetch server key")?;

        let status = res.status();
        if !status.is_success() {
            let body = res.text().await.unwrap_or_default();
            anyhow::bail!("Failed to fetch server key (HTTP {status}): {body}");
        }

        let resp: ServerKeyWrapper = res.json().await?;
        Ok(resp.data)
    }

    /// Sign TUF deploy metadata via the Connect platform.
    ///
    /// `runtime_uuid` is required: the server uses it to name the per-runtime
    /// delegation role (`runtime-<uuid>`) so the returned `delegated_targets_json`
    /// matches the path this CLI writes it to locally
    /// (`delegations/runtime-<uuid>.json`), which is where the device's TUF
    /// client expects to find it.
    pub async fn sign_for_deploy(
        &self,
        org: &str,
        targets: &[TargetFileInfo],
        runtime_uuid: &str,
    ) -> Result<SignForDeployResponse> {
        let url = format!("{}/api/orgs/{}/signing/sign-for-deploy", self.api_url, org);

        let res = self
            .http
            .post(&url)
            .header("authorization", format!("Bearer {}", self.token))
            .json(&serde_json::json!({ "targets": targets, "runtime_uuid": runtime_uuid }))
            .send()
            .await
            .context("Failed to sign deploy metadata")?;

        let status = res.status();
        if !status.is_success() {
            let body = res.text().await.unwrap_or_default();
            anyhow::bail!("Failed to sign deploy metadata (HTTP {status}): {body}");
        }

        let resp: SignForDeployWrapper = res.json().await?;
        Ok(resp.data)
    }
}

// ---------------------------------------------------------------------------
// Delegate key types
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize)]
pub struct RegisterDelegateKeyRequest {
    pub public_key_hex: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_type: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct ApproveDelegateKeyRequest {
    pub keyid: String,
}

#[derive(Debug, Deserialize)]
struct DelegateKeyWrapper {
    data: DelegateKeyData,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
pub struct DelegateKeyData {
    pub keyid: String,
    pub status: String,
    pub key_type: String,
    #[serde(default)]
    pub user_id: Option<String>,
    #[serde(default)]
    pub activated_at: Option<String>,
}

#[derive(Debug, Deserialize)]
struct DelegateKeyListWrapper {
    data: Vec<DelegateKeyData>,
}

impl ConnectClient {
    /// Register a delegate key with the server.
    pub async fn register_delegate_key(
        &self,
        org: &str,
        req: &RegisterDelegateKeyRequest,
    ) -> Result<DelegateKeyData> {
        let url = format!("{}/api/orgs/{}/signing/keys", self.api_url, org);

        let res = self
            .http
            .post(&url)
            .header("authorization", format!("Bearer {}", self.token))
            .json(req)
            .send()
            .await
            .context("Failed to register delegate key")?;

        let status = res.status();
        if !status.is_success() {
            let body = res.text().await.unwrap_or_default();
            anyhow::bail!("Failed to register delegate key (HTTP {status}): {body}");
        }

        let resp: DelegateKeyWrapper = res.json().await?;
        Ok(resp.data)
    }

    /// Approve a staged delegate key.
    pub async fn approve_delegate_key(
        &self,
        org: &str,
        req: &ApproveDelegateKeyRequest,
    ) -> Result<DelegateKeyData> {
        let url = format!("{}/api/orgs/{}/signing/keys/approve", self.api_url, org);

        let res = self
            .http
            .post(&url)
            .header("authorization", format!("Bearer {}", self.token))
            .json(req)
            .send()
            .await
            .context("Failed to approve delegate key")?;

        let status = res.status();
        if !status.is_success() {
            let body = res.text().await.unwrap_or_default();
            anyhow::bail!("Failed to approve delegate key (HTTP {status}): {body}");
        }

        let resp: DelegateKeyWrapper = res.json().await?;
        Ok(resp.data)
    }

    /// List delegate keys for an org.
    pub async fn list_delegate_keys(
        &self,
        org: &str,
        key_type: Option<&str>,
    ) -> Result<Vec<DelegateKeyData>> {
        let mut url = format!("{}/api/orgs/{}/signing/keys", self.api_url, org);
        if let Some(kt) = key_type {
            url.push_str(&format!("?key_type={kt}"));
        }

        let res = self
            .http
            .get(&url)
            .header("authorization", format!("Bearer {}", self.token))
            .send()
            .await
            .context("Failed to list delegate keys")?;

        let status = res.status();
        if !status.is_success() {
            let body = res.text().await.unwrap_or_default();
            anyhow::bail!("Failed to list delegate keys (HTTP {status}): {body}");
        }

        let resp: DelegateKeyListWrapper = res.json().await?;
        Ok(resp.data)
    }

    /// Discard a staged delegate key by keyid.
    pub async fn discard_staged_key(&self, org: &str, keyid: &str) -> Result<()> {
        let url = format!(
            "{}/api/orgs/{}/signing/keys/staged?keyid={}",
            self.api_url, org, keyid
        );

        let res = self
            .http
            .delete(&url)
            .header("authorization", format!("Bearer {}", self.token))
            .send()
            .await
            .context("Failed to discard staged key")?;

        let status = res.status();
        if !status.is_success() {
            let body = res.text().await.unwrap_or_default();
            anyhow::bail!("Failed to discard staged key (HTTP {status}): {body}");
        }

        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Trust status types
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct TrustStatusData {
    pub current_root_version: i64,
    pub setup_complete: bool,
    pub root_rotated: bool,
    #[serde(default)]
    pub security_level: i64,
    #[serde(default)]
    #[allow(dead_code)]
    pub has_pending_promotion: bool,
    pub root_version_distribution: Vec<RootVersionBucket>,
    pub total_tracked_devices: i64,
    pub stale_device_count: i64,
}

// ---------------------------------------------------------------------------
// Root promotion / server key rotation response types
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct ProposeWrapper {
    data: ProposeData,
}

#[derive(Debug, Deserialize)]
pub struct ProposeData {
    pub pending_root_json: String,
    pub version: i64,
}

#[derive(Debug, Deserialize)]
struct CommitWrapper {
    data: CommitData,
}

#[derive(Debug, Deserialize)]
pub struct CommitData {
    pub version: i64,
    pub security_level: i64,
}

#[derive(Debug, Deserialize)]
struct RotateWrapper {
    data: RotateData,
}

#[derive(Debug, Deserialize)]
pub struct RotateData {
    pub version: i64,
}

#[derive(Debug, Deserialize)]
pub struct RootVersionBucket {
    pub root_version: i64,
    pub count: i64,
}

impl ConnectClient {
    /// Fetch fleet trust posture for an org.
    pub async fn get_trust_status(&self, org: &str) -> Result<TrustStatusData> {
        let url = format!("{}/api/orgs/{}/trust/status", self.api_url, org);

        let res = self
            .http
            .get(&url)
            .header("authorization", format!("Bearer {}", self.token))
            .send()
            .await
            .context("Failed to fetch trust status")?;

        let status = res.status();
        if !status.is_success() {
            let body = res.text().await.unwrap_or_default();
            anyhow::bail!("Failed to fetch trust status (HTTP {status}): {body}");
        }

        let data: TrustStatusData = res.json().await?;
        Ok(data)
    }

    /// Propose root promotion (Level 1 → 2).
    pub async fn propose_promote_root(&self, org: &str) -> Result<ProposeData> {
        let url = format!(
            "{}/api/orgs/{}/trust/promote-root/propose",
            self.api_url, org
        );

        let res = self
            .http
            .post(&url)
            .header("authorization", format!("Bearer {}", self.token))
            .send()
            .await
            .context("Failed to propose root promotion")?;

        let status = res.status();
        if !status.is_success() {
            let body = res.text().await.unwrap_or_default();
            anyhow::bail!("Failed to propose root promotion (HTTP {status}): {body}");
        }

        let resp: ProposeWrapper = res.json().await?;
        Ok(resp.data)
    }

    /// Commit root promotion with the user's co-signature.
    pub async fn commit_promote_root(
        &self,
        org: &str,
        signature: &serde_json::Value,
    ) -> Result<CommitData> {
        let url = format!(
            "{}/api/orgs/{}/trust/promote-root/commit",
            self.api_url, org
        );

        let res = self
            .http
            .post(&url)
            .header("authorization", format!("Bearer {}", self.token))
            .json(&serde_json::json!({ "signature": signature }))
            .send()
            .await
            .context("Failed to commit root promotion")?;

        let status = res.status();
        if !status.is_success() {
            let body = res.text().await.unwrap_or_default();
            anyhow::bail!("Failed to commit root promotion (HTTP {status}): {body}");
        }

        let resp: CommitWrapper = res.json().await?;
        Ok(resp.data)
    }

    /// Rotate server signing key at Level 0/1 (no user action needed).
    pub async fn rotate_server_key(&self, org: &str) -> Result<RotateData> {
        let url = format!("{}/api/orgs/{}/trust/rotate-server-key", self.api_url, org);

        let res = self
            .http
            .post(&url)
            .header("authorization", format!("Bearer {}", self.token))
            .send()
            .await
            .context("Failed to rotate server key")?;

        let status = res.status();
        if !status.is_success() {
            let body = res.text().await.unwrap_or_default();
            anyhow::bail!("Failed to rotate server key (HTTP {status}): {body}");
        }

        let resp: RotateWrapper = res.json().await?;
        Ok(resp.data)
    }

    /// Propose server key rotation at Level 2 (requires user co-signing).
    pub async fn propose_rotate_server_key(&self, org: &str) -> Result<ProposeData> {
        let url = format!(
            "{}/api/orgs/{}/trust/rotate-server-key/propose",
            self.api_url, org
        );

        let res = self
            .http
            .post(&url)
            .header("authorization", format!("Bearer {}", self.token))
            .send()
            .await
            .context("Failed to propose server key rotation")?;

        let status = res.status();
        if !status.is_success() {
            let body = res.text().await.unwrap_or_default();
            anyhow::bail!("Failed to propose server key rotation (HTTP {status}): {body}");
        }

        let resp: ProposeWrapper = res.json().await?;
        Ok(resp.data)
    }

    /// Commit Level 2 server key rotation with the user's signature.
    pub async fn commit_rotate_server_key(
        &self,
        org: &str,
        signature: &serde_json::Value,
    ) -> Result<CommitData> {
        let url = format!(
            "{}/api/orgs/{}/trust/rotate-server-key/commit",
            self.api_url, org
        );

        let res = self
            .http
            .post(&url)
            .header("authorization", format!("Bearer {}", self.token))
            .json(&serde_json::json!({ "signature": signature }))
            .send()
            .await
            .context("Failed to commit server key rotation")?;

        let status = res.status();
        if !status.is_success() {
            let body = res.text().await.unwrap_or_default();
            anyhow::bail!("Failed to commit server key rotation (HTTP {status}): {body}");
        }

        let resp: CommitWrapper = res.json().await?;
        Ok(resp.data)
    }

    // -----------------------------------------------------------------------
    // Deployments
    // -----------------------------------------------------------------------

    /// List runtimes for a project, optionally filtered by status.
    pub async fn list_runtimes(
        &self,
        org: &str,
        project: &str,
        status: Option<&str>,
    ) -> Result<Vec<RuntimeListItem>> {
        let url = list_runtimes_url(&self.api_url, org, project, status);

        let res = self
            .http
            .get(&url)
            .header("authorization", format!("Bearer {}", self.token))
            .send()
            .await
            .context("Failed to list runtimes")?;

        let status = res.status();
        if !status.is_success() {
            let body = res.text().await.unwrap_or_default();
            anyhow::bail!("Failed to list runtimes (HTTP {status}): {body}");
        }

        let body: serde_json::Value = res.json().await?;
        let data = body.get("data").cloned().unwrap_or(serde_json::json!([]));
        let runtimes: Vec<RuntimeListItem> = serde_json::from_value(data)?;
        Ok(runtimes)
    }

    /// Create a deployment.
    pub async fn create_deployment(
        &self,
        org: &str,
        project: &str,
        req: &CreateDeploymentRequest,
    ) -> Result<DeploymentInfo> {
        let url = format!(
            "{}/api/orgs/{}/projects/{}/deployments",
            self.api_url, org, project
        );

        let res = self
            .http
            .post(&url)
            .header("authorization", format!("Bearer {}", self.token))
            .json(req)
            .send()
            .await
            .context("Failed to create deployment")?;

        let status = res.status();
        if !status.is_success() {
            let body = res.text().await.unwrap_or_default();
            anyhow::bail!("Failed to create deployment (HTTP {status}): {body}");
        }

        let body: serde_json::Value = res.json().await?;
        let data = body.get("data").cloned().context("Response missing data")?;
        let deployment: DeploymentInfo = serde_json::from_value(data)?;
        Ok(deployment)
    }

    /// Activate a deployment (transition from draft to active).
    pub async fn activate_deployment(
        &self,
        org: &str,
        project: &str,
        deployment_id: &str,
    ) -> Result<DeploymentInfo> {
        let url = format!(
            "{}/api/orgs/{}/projects/{}/deployments/{}",
            self.api_url, org, project, deployment_id
        );

        let req = UpdateDeploymentRequest {
            deployment: UpdateDeploymentParams {
                status: "active".to_string(),
            },
        };

        let res = self
            .http
            .put(&url)
            .header("authorization", format!("Bearer {}", self.token))
            .json(&req)
            .send()
            .await
            .context("Failed to activate deployment")?;

        let status = res.status();
        if !status.is_success() {
            let body = res.text().await.unwrap_or_default();
            anyhow::bail!("Failed to activate deployment (HTTP {status}): {body}");
        }

        let body: serde_json::Value = res.json().await?;
        let data = body.get("data").cloned().context("Response missing data")?;
        let deployment: DeploymentInfo = serde_json::from_value(data)?;
        Ok(deployment)
    }
}

/// Parse a reclaim approve/deny response, mapping known 422 error codes to
/// readable messages and returning the updated request on success.
async fn parse_reclaim_response(res: reqwest::Response, action: &str) -> Result<ReclaimRequest> {
    let http_status = res.status();
    if !http_status.is_success() {
        let body = res.text().await.unwrap_or_default();
        let msg = format_reclaim_error(http_status, &body);
        anyhow::bail!("Failed to {action} reclaim request: {msg}");
    }

    let body: serde_json::Value = res.json().await?;
    let data = body.get("data").cloned().context("Response missing data")?;
    let request: ReclaimRequest = serde_json::from_value(data)?;
    Ok(request)
}

/// Map known reclaim API error codes to readable messages, falling back to
/// the raw HTTP status + body for anything we don't recognize.
fn format_reclaim_error(http_status: reqwest::StatusCode, body: &str) -> String {
    let parsed: Option<serde_json::Value> = serde_json::from_str(body).ok();
    let error_code = parsed
        .as_ref()
        .and_then(|v| v.get("error"))
        .and_then(|v| v.as_str());

    match (http_status.as_u16(), error_code) {
        (422, Some("not_pending")) => {
            "request is not pending (already approved, denied, completed, or expired)".to_string()
        }
        (422, Some("not_denied")) => "only denied reclaim requests can be deleted".to_string(),
        (422, Some("claim_token_unavailable")) => {
            "the originating claim token is no longer available".to_string()
        }
        (422, Some("expired_token")) => "the originating claim token has expired".to_string(),
        (422, Some("invalid_token")) => {
            "the originating claim token is no longer valid".to_string()
        }
        (422, Some("invalid_device_id")) => {
            "--device-id must be a valid UUID".to_string()
        }
        (401, _) => "not authenticated (run 'avocado connect auth login')".to_string(),
        (403, _) => "not authorized for this organization (your CLI token is scoped to a different org; check 'avocado connect auth status' or run 'avocado connect auth login' for the right org)".to_string(),
        (404, _) => "reclaim request not found".to_string(),
        _ => format!("HTTP {http_status}: {body}"),
    }
}

fn list_runtimes_url(api_url: &str, org: &str, project: &str, status: Option<&str>) -> String {
    let mut url = format!("{api_url}/api/orgs/{org}/projects/{project}/runtimes");
    if let Some(status) = status {
        url.push_str(&format!("?status={status}"));
    }
    url
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// `AVOCADO_CONNECT_TOKEN` authenticates every `connect` command with no
    /// `credentials.json`, at `AVOCADO_CONNECT_URL` when that is set.
    #[test]
    #[serial_test::serial(offline)]
    fn the_env_token_stands_in_for_the_stored_profiles() {
        std::env::set_var("AVOCADO_CONNECT_TOKEN", "ci-token");
        std::env::set_var("AVOCADO_CONNECT_URL", "https://connect.example");
        let cfg = load_config();
        std::env::remove_var("AVOCADO_CONNECT_TOKEN");
        std::env::remove_var("AVOCADO_CONNECT_URL");
        let cfg = cfg.unwrap().expect("a config from the env token");
        let (name, profile) = cfg.resolve_profile(None, Some("some-org")).unwrap();
        assert_eq!(name, ENV_PROFILE);
        assert_eq!(profile.token, "ci-token");
        assert_eq!(profile.api_url, "https://connect.example");
    }

    /// Answer one request on localhost with `status` and `body`; returns the
    /// base URL.
    fn one_shot_api(status: &'static str, body: &'static str) -> String {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            if let Ok((mut s, _)) = listener.accept() {
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf);
                let _ = write!(
                    s,
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
            }
        });
        url
    }

    #[tokio::test]
    async fn get_me_full_reads_the_extensions_of_each_org() {
        let url = one_shot_api(
            "200 OK",
            r#"{"data":{"user":{"email":"a@x","name":"A"},"token":null,"organizations":[
                {"id":"o1","name":"One","role":"owner","extensions":["observability","logging"]},
                {"id":"o2","name":"Two","role":"member","extensions":[]},
                {"id":"o3","name":"Old","role":"member"}]}}"#,
        );
        let me = ConnectClient::from_profile(&profile_at(&url, "t"))
            .unwrap()
            .get_me_full()
            .await
            .unwrap();
        let ext: Vec<_> = me
            .organizations
            .iter()
            .map(|o| o.extensions.clone())
            .collect();
        assert_eq!(
            ext,
            vec![
                Some(vec!["observability".to_string(), "logging".to_string()]),
                Some(vec![]),
                None
            ]
        );
    }

    #[tokio::test]
    async fn get_me_full_refused_token_is_a_typed_error() {
        let url = one_shot_api("401 Unauthorized", r#"{"error":"unauthorized"}"#);
        let err = ConnectClient::from_profile(&profile_at(&url, "t"))
            .unwrap()
            .get_me_full()
            .await
            .unwrap_err();
        let failed = err.downcast_ref::<AuthCheckFailed>().expect("typed error");
        assert_eq!(failed.status, reqwest::StatusCode::UNAUTHORIZED);
        assert_eq!(err.to_string(), "Auth check failed (HTTP 401 Unauthorized)");
    }

    fn profile_at(url: &str, token: &str) -> Profile {
        Profile {
            api_url: url.to_string(),
            token: token.to_string(),
            user: ProfileUser {
                email: String::new(),
                name: String::new(),
            },
            created_at: String::new(),
            organization_id: None,
        }
    }

    /// Logging out of the default profile and back in leaves a default that
    /// exists, as the desktop's Sign out / Sign in do.
    #[test]
    fn logout_then_login_keeps_a_live_default() {
        let mut cfg = ConnectConfig::new_with_profile("dev", profile_at("https://onprem", "d"));
        cfg.upsert_profile("bethlehem", profile_at("https://onprem", "b"));
        assert_eq!(
            cfg.default_profile, "dev",
            "a second login keeps the default"
        );
        cfg.upsert_profile("zulu", profile_at("https://onprem", "z"));
        assert!(cfg.remove_profile("dev"));
        assert_eq!(
            cfg.default_profile, "bethlehem",
            "the first remaining profile by name, not the last or HashMap order"
        );
        assert!(cfg.remove_profile("bethlehem"));
        assert_eq!(cfg.default_profile, "zulu");
        assert!(cfg.remove_profile("zulu"));
        cfg.upsert_profile("default", profile_at("https://connect.example", "p"));
        assert_eq!(cfg.default_profile, "default");
        assert_eq!(cfg.resolve_profile(None, None).unwrap().0, "default");
        // A file left pointing at a removed profile heals on the next login.
        cfg.default_profile = "gone".into();
        cfg.upsert_profile("default", profile_at("https://connect.example", "p2"));
        assert_eq!(cfg.default_profile, "default");
    }

    /// The saved credentials are owner-only, including a file an older CLI
    /// left at 0644.
    // Linux only: XDG_CONFIG_HOME does not move ProjectDirs on macOS or
    // Windows, so elsewhere this would rewrite the real credentials.
    #[cfg(target_os = "linux")]
    #[test]
    #[serial_test::serial(offline)]
    fn saved_credentials_are_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let home = tempfile::tempdir().unwrap();
        let old = std::env::var_os("XDG_CONFIG_HOME");
        std::env::set_var("XDG_CONFIG_HOME", home.path());
        let cfg =
            ConnectConfig::new_with_profile("default", profile_at("https://connect.example", "t"));
        let mode = |p: &std::path::Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        let saved = save_config(&cfg).and_then(|_| {
            let path = get_config_path()?;
            let fresh = (mode(&path), mode(path.parent().unwrap()));
            fs::set_permissions(&path, fs::Permissions::from_mode(0o644))?;
            fs::set_permissions(path.parent().unwrap(), fs::Permissions::from_mode(0o755))?;
            save_config(&cfg)?;
            Ok((fresh, (mode(&path), mode(path.parent().unwrap()))))
        });
        match old {
            Some(v) => std::env::set_var("XDG_CONFIG_HOME", v),
            None => std::env::remove_var("XDG_CONFIG_HOME"),
        }
        let (fresh, tightened) = saved.unwrap();
        assert_eq!(fresh, (0o600, 0o700));
        assert_eq!(tightened, (0o600, 0o700));
    }

    /// A token alone talks to the production server, as feeds do, never to
    /// the stored profile's server.
    #[test]
    #[serial_test::serial(offline)]
    fn a_token_alone_uses_the_production_server() {
        std::env::set_var("AVOCADO_CONNECT_TOKEN", "ci-token");
        std::env::remove_var("AVOCADO_CONNECT_URL");
        let cfg = load_config();
        std::env::remove_var("AVOCADO_CONNECT_TOKEN");
        let cfg = cfg.unwrap().unwrap();
        let (_, profile) = cfg.resolve_profile(None, None).unwrap();
        assert_eq!(profile.api_url, "https://connect.peridio.com");
    }

    /// With neither env var set, commands use the stored default profile.
    // Linux only, as for saved_credentials_are_owner_only.
    #[cfg(target_os = "linux")]
    #[test]
    #[serial_test::serial(offline)]
    fn the_stored_profile_is_used_without_the_env() {
        let home = tempfile::tempdir().unwrap();
        let old = std::env::var_os("XDG_CONFIG_HOME");
        std::env::set_var("XDG_CONFIG_HOME", home.path());
        std::env::remove_var("AVOCADO_CONNECT_TOKEN");
        std::env::remove_var("AVOCADO_CONNECT_URL");
        save_config(&ConnectConfig::new_with_profile(
            "default",
            profile_at("https://connect.example", "stored-token"),
        ))
        .unwrap();
        let cfg = load_config();
        match old {
            Some(v) => std::env::set_var("XDG_CONFIG_HOME", v),
            None => std::env::remove_var("XDG_CONFIG_HOME"),
        }
        let cfg = cfg.unwrap().expect("the stored config");
        let (name, profile) = cfg.resolve_profile(None, None).unwrap();
        assert_eq!(name, "default");
        assert_eq!(profile.token, "stored-token");
    }

    /// `AVOCADO_CONNECT_URL` alone picks the stored profile for that server,
    /// even when the default is for another.
    #[test]
    fn a_url_alone_picks_the_profile_for_that_server() {
        let mut cfg =
            ConnectConfig::new_with_profile("prod", profile_at("https://prod.example", "p"));
        cfg.profiles.insert(
            "staging".into(),
            profile_at("https://staging.example/", "s"),
        );
        let cfg = cfg.for_url("https://staging.example").unwrap();
        let (name, profile) = cfg.resolve_profile(None, None).unwrap();
        assert_eq!((name, profile.token.as_str()), ("staging", "s"));
        assert!(!cfg.profiles.contains_key("prod"));
    }

    /// With no stored profile for `AVOCADO_CONNECT_URL`, the command fails
    /// instead of sending another server's token.
    #[test]
    fn a_url_alone_with_no_profile_for_it_is_an_error() {
        let cfg = ConnectConfig::new_with_profile("prod", profile_at("https://prod.example", "p"));
        let err = cfg
            .for_url("https://staging.example")
            .unwrap_err()
            .to_string();
        assert!(err.contains("https://staging.example"), "{err}");
        assert!(
            err.contains("default profile is for https://prod.example"),
            "{err}"
        );
        assert!(err.contains("AVOCADO_CONNECT_TOKEN"), "{err}");
    }

    #[test]
    fn list_runtimes_url_without_filter_includes_drafts() {
        assert_eq!(
            list_runtimes_url("https://connect.example", "org", "project", None),
            "https://connect.example/api/orgs/org/projects/project/runtimes"
        );
    }

    #[test]
    fn list_runtimes_url_published_filter_for_deploy_picker() {
        assert_eq!(
            list_runtimes_url(
                "https://connect.example",
                "org",
                "project",
                Some("published")
            ),
            "https://connect.example/api/orgs/org/projects/project/runtimes?status=published"
        );
    }

    #[test]
    fn list_runtimes_url_draft_filter() {
        assert_eq!(
            list_runtimes_url("https://connect.example", "org", "project", Some("draft")),
            "https://connect.example/api/orgs/org/projects/project/runtimes?status=draft"
        );
    }

    #[test]
    fn format_reclaim_error_maps_known_422_codes() {
        let cases = [
            ("not_pending", "request is not pending"),
            ("not_denied", "only denied reclaim requests can be deleted"),
            (
                "claim_token_unavailable",
                "the originating claim token is no longer available",
            ),
            ("expired_token", "the originating claim token has expired"),
            (
                "invalid_token",
                "the originating claim token is no longer valid",
            ),
        ];
        for (code, expected_substring) in cases {
            let body = format!(r#"{{"error":"{code}","message":"unused"}}"#);
            let msg = format_reclaim_error(reqwest::StatusCode::UNPROCESSABLE_ENTITY, &body);
            assert!(
                msg.contains(expected_substring),
                "code {code}: expected '{expected_substring}' in '{msg}'"
            );
            // Should not include raw HTTP status when we recognize the code.
            assert!(
                !msg.contains("HTTP 422"),
                "should not leak HTTP status for {code}"
            );
        }
    }

    #[test]
    fn format_reclaim_error_maps_404_to_not_found() {
        let msg = format_reclaim_error(reqwest::StatusCode::NOT_FOUND, "{}");
        assert_eq!(msg, "reclaim request not found");
    }

    #[test]
    fn format_reclaim_error_maps_422_invalid_device_id() {
        let body = r#"{"error":"invalid_device_id","message":"device_id must be a valid UUID."}"#;
        let msg = format_reclaim_error(reqwest::StatusCode::UNPROCESSABLE_ENTITY, body);
        assert!(msg.contains("--device-id must be a valid UUID"));
        assert!(!msg.contains("HTTP 422"), "should not leak HTTP status");
    }

    #[test]
    fn format_reclaim_error_maps_403_to_org_scope_error() {
        let body = r#"{"error":"forbidden","message":"Token is not scoped to this organization"}"#;
        let msg = format_reclaim_error(reqwest::StatusCode::FORBIDDEN, body);
        assert!(msg.contains("not authorized for this organization"));
        assert!(msg.contains("scoped to a different org"));
        assert!(!msg.contains("HTTP 403"), "should not leak HTTP status");
        assert!(
            !msg.contains("Token is not scoped"),
            "should not leak raw API message"
        );
    }

    #[test]
    fn format_reclaim_error_maps_401_to_auth_error() {
        let msg = format_reclaim_error(reqwest::StatusCode::UNAUTHORIZED, "{}");
        assert!(msg.contains("not authenticated"));
        assert!(msg.contains("avocado connect auth login"));
    }

    #[test]
    fn format_reclaim_error_falls_back_to_raw_for_unknown_status() {
        let msg = format_reclaim_error(reqwest::StatusCode::INTERNAL_SERVER_ERROR, "boom");
        assert!(msg.contains("HTTP 500"));
        assert!(msg.contains("boom"));
    }

    #[test]
    fn format_reclaim_error_falls_back_to_raw_for_unknown_422_code() {
        let body = r#"{"error":"unrecognized_code"}"#;
        let msg = format_reclaim_error(reqwest::StatusCode::UNPROCESSABLE_ENTITY, body);
        assert!(msg.contains("HTTP 422"));
        assert!(msg.contains("unrecognized_code"));
    }

    #[test]
    fn format_reclaim_error_handles_non_json_body() {
        let msg = format_reclaim_error(reqwest::StatusCode::UNPROCESSABLE_ENTITY, "not json");
        assert!(msg.contains("HTTP 422"));
        assert!(msg.contains("not json"));
    }

    #[test]
    fn test_trust_status_data_deserializes_all_fields() {
        let json_val = json!({
            "current_root_version": 3,
            "setup_complete": true,
            "root_rotated": true,
            "security_level": 2,
            "has_pending_promotion": false,
            "root_version_distribution": [
                {"root_version": 1, "count": 5},
                {"root_version": 2, "count": 10}
            ],
            "total_tracked_devices": 15,
            "stale_device_count": 2
        });

        let data: TrustStatusData = serde_json::from_value(json_val).unwrap();
        assert_eq!(data.current_root_version, 3);
        assert!(data.setup_complete);
        assert!(data.root_rotated);
        assert_eq!(data.security_level, 2);
        assert!(!data.has_pending_promotion);
        assert_eq!(data.root_version_distribution.len(), 2);
        assert_eq!(data.root_version_distribution[0].root_version, 1);
        assert_eq!(data.root_version_distribution[0].count, 5);
        assert_eq!(data.total_tracked_devices, 15);
        assert_eq!(data.stale_device_count, 2);
    }

    #[test]
    fn test_trust_status_data_defaults_for_missing_optional_fields() {
        let json_val = json!({
            "current_root_version": 0,
            "setup_complete": false,
            "root_rotated": false,
            "root_version_distribution": [],
            "total_tracked_devices": 0,
            "stale_device_count": 0
        });

        let data: TrustStatusData = serde_json::from_value(json_val).unwrap();
        assert_eq!(data.security_level, 0);
        assert!(!data.has_pending_promotion);
    }

    #[test]
    fn test_propose_data_deserializes() {
        let json_val = json!({
            "data": {
                "pending_root_json": "{\"signed\":{\"_type\":\"root\"}}",
                "version": 2
            }
        });

        let wrapper: ProposeWrapper = serde_json::from_value(json_val).unwrap();
        assert_eq!(wrapper.data.version, 2);
        assert!(!wrapper.data.pending_root_json.is_empty());
    }

    #[test]
    fn test_commit_data_deserializes() {
        let json_val = json!({
            "data": {
                "version": 3,
                "security_level": 2
            }
        });

        let wrapper: CommitWrapper = serde_json::from_value(json_val).unwrap();
        assert_eq!(wrapper.data.version, 3);
        assert_eq!(wrapper.data.security_level, 2);
    }

    #[test]
    fn test_rotate_data_deserializes() {
        let json_val = json!({
            "data": {
                "version": 4
            }
        });

        let wrapper: RotateWrapper = serde_json::from_value(json_val).unwrap();
        assert_eq!(wrapper.data.version, 4);
    }

    // --- classify_upload_part_error ---

    #[test]
    fn test_classify_400_expired_token_is_url_expired() {
        let body = "<Error><Code>ExpiredToken</Code><Message>The provided token has expired.</Message></Error>";
        let err = classify_upload_part_error(400, body);
        assert!(
            matches!(err, UploadPartError::UrlExpired { status: 400, .. }),
            "expected UrlExpired, got {err}"
        );
    }

    #[test]
    fn test_classify_403_request_expired_code_is_url_expired() {
        let body =
            "<Error><Code>RequestExpired</Code><Message>Request has expired.</Message></Error>";
        let err = classify_upload_part_error(403, body);
        assert!(
            matches!(err, UploadPartError::UrlExpired { status: 403, .. }),
            "expected UrlExpired, got {err}"
        );
    }

    #[test]
    fn test_classify_403_request_has_expired_message_is_url_expired() {
        let body = "<Error><Code>AccessDenied</Code><Message>Request has expired</Message></Error>";
        let err = classify_upload_part_error(403, body);
        assert!(
            matches!(err, UploadPartError::UrlExpired { status: 403, .. }),
            "expected UrlExpired, got {err}"
        );
    }

    #[test]
    fn test_classify_403_unrelated_access_denied_is_http_error() {
        let body = "<Error><Code>AccessDenied</Code><Message>Access Denied</Message></Error>";
        let err = classify_upload_part_error(403, body);
        assert!(
            matches!(err, UploadPartError::HttpError { status: 403, .. }),
            "expected HttpError, got {err}"
        );
    }

    #[test]
    fn test_classify_403_signature_mismatch_is_http_error() {
        let body = "<Error><Code>SignatureDoesNotMatch</Code><Message>The request signature we calculated does not match the signature you provided.</Message></Error>";
        let err = classify_upload_part_error(403, body);
        assert!(
            matches!(err, UploadPartError::HttpError { status: 403, .. }),
            "expected HttpError, got {err}"
        );
    }

    #[test]
    fn test_classify_400_without_expired_token_is_http_error() {
        let body = "<Error><Code>MalformedXML</Code><Message>Bad request.</Message></Error>";
        let err = classify_upload_part_error(400, body);
        assert!(
            matches!(err, UploadPartError::HttpError { status: 400, .. }),
            "expected HttpError, got {err}"
        );
    }

    #[test]
    fn test_classify_500_is_http_error() {
        let body = "Internal Server Error";
        let err = classify_upload_part_error(500, body);
        assert!(
            matches!(err, UploadPartError::HttpError { status: 500, .. }),
            "expected HttpError, got {err}"
        );
    }

    // --- ArtifactParam serialization ---

    #[test]
    fn test_artifact_param_includes_part_checksums_when_present() {
        let param = ArtifactParam {
            image_id: "test-id".to_string(),
            size_bytes: 1024,
            sha256: "abc".to_string(),
            part_size: 52_428_800,
            part_checksums: vec!["checksum1==".to_string(), "checksum2==".to_string()],
            sbom: None,
        };
        let json = serde_json::to_value(&param).unwrap();
        assert_eq!(json["part_checksums"].as_array().unwrap().len(), 2);
        assert_eq!(json["part_size"], 52_428_800);
    }

    #[test]
    fn test_artifact_param_omits_part_checksums_when_empty() {
        let param = ArtifactParam {
            image_id: "test-id".to_string(),
            size_bytes: 1024,
            sha256: "abc".to_string(),
            part_size: 52_428_800,
            part_checksums: vec![],
            sbom: None,
        };
        let json = serde_json::to_value(&param).unwrap();
        assert!(json.get("part_checksums").is_none());
        assert_eq!(json["part_size"], 52_428_800);
    }

    #[test]
    fn test_completed_part_serializes_checksum() {
        let part = CompletedPart {
            part_number: 1,
            etag: "\"abc\"".to_string(),
            checksum_sha256: "base64hash==".to_string(),
        };
        let json = serde_json::to_value(&part).unwrap();
        assert_eq!(json["checksum_sha256"], "base64hash==");
        assert_eq!(json["part_number"], 1);
        assert_eq!(json["etag"], "\"abc\"");
    }

    // --- classify_upload_part_error ---

    #[test]
    fn test_classify_preserves_body() {
        let body = "<Error><Code>ExpiredToken</Code></Error>";
        let err = classify_upload_part_error(400, body);
        if let UploadPartError::UrlExpired { body: b, .. } = err {
            assert_eq!(b, body);
        } else {
            panic!("expected UrlExpired");
        }
    }

    #[test]
    fn test_sign_for_deploy_response_deserializes_four_fields() {
        let raw = r#"{
            "data": {
                "targets_json": "{\"targets\":true}",
                "snapshot_json": "{\"snapshot\":true}",
                "timestamp_json": "{\"timestamp\":true}",
                "delegated_targets_json": "{\"delegated\":true}"
            }
        }"#;
        let resp: SignForDeployWrapper = serde_json::from_str(raw).unwrap();
        assert_eq!(resp.data.targets_json, "{\"targets\":true}");
        assert_eq!(resp.data.snapshot_json, "{\"snapshot\":true}");
        assert_eq!(resp.data.timestamp_json, "{\"timestamp\":true}");
        assert_eq!(resp.data.delegated_targets_json, "{\"delegated\":true}");
    }
}
