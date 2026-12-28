use anyhow::{Context, Result};
use chrono::Utc;
use serde_json::json;

use crate::commands::connect::client::{
    self, CohortInfo, ConnectClient, CreateDeploymentParams, CreateDeploymentRequest,
    DeploymentInfo, RuntimeListItem,
};
use crate::utils::output::{print_info, print_success, print_warning, OutputLevel};
use crate::utils::output_format::{
    emit_json_event, emit_step, emit_step_error, emit_task_registered, is_json_output_active,
    JsonOutputGuard, OutputFormat,
};

// Step names for the desktop per-step strip.
const PHASE_RESOLVE: &str = "resolve";
const PHASE_CREATE: &str = "create-deployment";
const PHASE_ACTIVATE: &str = "activate";

/// Largest failure threshold Connect accepts on a deployment.
pub const MAX_FAILURES_LIMIT: u32 = 1_000_000;

/// Refuse a threshold Connect would reject, before any login, upload or request.
pub(crate) fn check_max_failures(flag: &str, value: Option<u32>) -> Result<()> {
    if value.is_some_and(|n| !(1..=MAX_FAILURES_LIMIT).contains(&n)) {
        anyhow::bail!("{flag} must be between 1 and {MAX_FAILURES_LIMIT}");
    }
    Ok(())
}

/// Create the deployment and check that Connect stored the failure limit. A
/// Connect that does not know `max_failures` ignores it and still answers 201,
/// so without this check the deployment would run with no limit.
async fn create_checked(
    client: &ConnectClient,
    org: &str,
    project: &str,
    req: &CreateDeploymentRequest,
) -> Result<DeploymentInfo> {
    let deployment = client.create_deployment(org, project, req).await?;
    if let Some(limit) = req.deployment.max_failures {
        if deployment.max_failures != Some(limit) {
            let cause = match deployment.max_failures {
                Some(stored) => format!("Connect stored a failure limit of {stored}"),
                None => "this Connect may not support failure limits".to_string(),
            };
            anyhow::bail!(
                "Deployment '{}' (id: {}) was created without the requested failure limit of \
                 {limit}: {cause}. It was not activated and is still in draft. Delete it in \
                 Connect: activating it would not apply the requested limit.",
                deployment.name,
                deployment.id
            );
        }
    }
    Ok(deployment)
}

/// Run a phase, emitting `running` → `success`/`failed` (+ `step_error`) so the
/// desktop strip tracks fleet-deploy progress like build/install.
async fn run_phase<T>(name: &str, fut: impl std::future::Future<Output = Result<T>>) -> Result<T> {
    emit_step(name, "running");
    match fut.await {
        Ok(v) => {
            emit_step(name, "success");
            Ok(v)
        }
        Err(e) => {
            emit_step_error(name, &format!("{e:#}"));
            emit_step(name, "failed");
            Err(e)
        }
    }
}

pub struct ConnectDeployCommand {
    pub org: String,
    pub project: String,
    pub runtime: Option<String>,
    pub cohort: Option<String>,
    pub name: Option<String>,
    pub description: Option<String>,
    pub tags: Vec<String>,
    pub activate: bool,
    pub max_failures: Option<u32>,
    pub profile: Option<String>,
    pub output: OutputFormat,
}

impl ConnectDeployCommand {
    pub async fn execute(&self) -> Result<()> {
        check_max_failures("--max-failures", self.max_failures)?;
        if self.output.is_json() {
            if self.runtime.is_none() {
                anyhow::bail!("--runtime is required when using --output json");
            }
            if self.cohort.is_none() {
                anyhow::bail!("--cohort is required when using --output json");
            }
        }

        let _json_guard = self.output.is_json().then(JsonOutputGuard::enable);
        let result = self.execute_inner().await;
        if let Err(e) = &result {
            if is_json_output_active() {
                emit_json_event(&json!({ "event": "error", "message": format!("{e:#}") }));
            }
        }
        result
    }

    fn build_request(
        &self,
        name: String,
        cohort_id: String,
        runtime_id: String,
    ) -> CreateDeploymentRequest {
        CreateDeploymentRequest {
            deployment: CreateDeploymentParams {
                name,
                cohort_id,
                runtime_id,
                description: self.description.clone(),
                filter_tags: self.tags.clone(),
                max_failures: self.max_failures,
            },
        }
    }

    async fn execute_inner(&self) -> Result<()> {
        // Register steps up front so the desktop shows the full list.
        emit_task_registered(PHASE_RESOLVE, "Resolve runtime + cohort");
        emit_task_registered(PHASE_CREATE, "Create deployment");
        emit_task_registered(PHASE_ACTIVATE, "Activate deployment");

        let config = client::load_config()?
            .ok_or_else(|| anyhow::anyhow!("Not logged in. Run 'avocado connect auth login'"))?;
        let (_, profile) = config.resolve_profile(self.profile.as_deref(), Some(&self.org))?;
        let client = ConnectClient::from_profile(profile)?;

        let (selected_runtime, selected_cohort) = run_phase(PHASE_RESOLVE, async {
            let r = self.resolve_runtime(&client).await?;
            let c = self.resolve_cohort(&client).await?;
            Ok((r, c))
        })
        .await?;

        let version_display = selected_runtime
            .display_version
            .as_deref()
            .unwrap_or(&selected_runtime.version);
        let deploy_name = self.name.clone().unwrap_or_else(|| {
            let timestamp = Utc::now().format("%Y%m%d-%H%M%S");
            format!("{version_display}-{timestamp}")
        });

        print_info(
            &format!("Creating deployment '{deploy_name}'..."),
            OutputLevel::Normal,
        );

        let req = self.build_request(
            deploy_name.clone(),
            selected_cohort.id.clone(),
            selected_runtime.id.clone(),
        );

        let deployment = run_phase(
            PHASE_CREATE,
            create_checked(&client, &self.org, &self.project, &req),
        )
        .await?;

        let final_status = if self.activate {
            print_info("Activating deployment...", OutputLevel::Normal);
            emit_step(PHASE_ACTIVATE, "running");
            match client
                .activate_deployment(&self.org, &self.project, &deployment.id)
                .await
            {
                Ok(activated) => {
                    emit_step(PHASE_ACTIVATE, "success");
                    activated.status
                }
                Err(e) => {
                    // Activation failure is non-fatal: the deployment exists in
                    // draft. Surface it as a step error but don't fail the run.
                    emit_step_error(PHASE_ACTIVATE, &format!("{e}"));
                    emit_step(PHASE_ACTIVATE, "failed");
                    print_warning(
                        &format!(
                            "Deployment created but activation failed: {e}\n  \
                             The deployment is still in draft. Activate manually or investigate the error."
                        ),
                        OutputLevel::Normal,
                    );
                    deployment.status.clone()
                }
            }
        } else {
            emit_step(PHASE_ACTIVATE, "skipped");
            deployment.status.clone()
        };

        if self.output.is_json() {
            emit_json_event(&json!({
                "event": "complete",
                "deployment_id": deployment.id,
                "deployment_name": deploy_name,
                "runtime_id": selected_runtime.id,
                "cohort_id": selected_cohort.id,
                "status": final_status,
            }));
        } else {
            println!();
            print_success(
                &format!(
                    "Deployment '{}' created (id: {})",
                    deploy_name, deployment.id
                ),
                OutputLevel::Normal,
            );
            println!("  Runtime:  {} ({})", version_display, selected_runtime.id);
            if !selected_cohort.name.is_empty() {
                println!(
                    "  Cohort:   {} ({})",
                    selected_cohort.name, selected_cohort.id
                );
            } else {
                println!("  Cohort:   {}", selected_cohort.id);
            }
            if !self.tags.is_empty() {
                println!("  Tags:     {}", self.tags.join(", "));
            }
            println!("  Status:   {final_status}");
        }

        Ok(())
    }

    async fn resolve_runtime(&self, client: &ConnectClient) -> Result<RuntimeListItem> {
        let runtimes = client
            .list_runtimes(&self.org, &self.project, Some("published"))
            .await?;

        if let Some(ref runtime_flag) = self.runtime {
            return runtimes
                .into_iter()
                .find(|r| r.id == *runtime_flag)
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "Runtime '{}' not found in project. Use 'avocado connect upload' first.",
                        runtime_flag
                    )
                });
        }

        if runtimes.is_empty() {
            anyhow::bail!("No runtimes found. Upload one first with 'avocado connect upload'.");
        }

        if runtimes.len() == 1 {
            let rt = runtimes[0].clone();
            print_info(
                &format!(
                    "Auto-selected runtime: {} ({})",
                    rt.display_version.as_deref().unwrap_or(&rt.version),
                    rt.id
                ),
                OutputLevel::Normal,
            );
            return Ok(rt);
        }

        prompt_select_runtime(&runtimes)
    }

    async fn resolve_cohort(&self, client: &ConnectClient) -> Result<CohortInfo> {
        let cohorts = client.list_cohorts(&self.org, &self.project).await?;

        if let Some(ref cohort_flag) = self.cohort {
            return cohorts
                .into_iter()
                .find(|c| c.id == *cohort_flag)
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "Cohort '{}' not found in project. Available: {}",
                        cohort_flag,
                        "none (or check project membership)"
                    )
                });
        }

        if cohorts.is_empty() {
            anyhow::bail!("No cohorts found in project. Create one first in the web UI.");
        }

        if cohorts.len() == 1 {
            let cohort = cohorts[0].clone();
            print_info(
                &format!("Auto-selected cohort: {} ({})", cohort.name, cohort.id),
                OutputLevel::Normal,
            );
            return Ok(cohort);
        }

        prompt_select_cohort(&cohorts)
    }
}

/// Parameters for deploy-after-upload.
pub struct DeployAfterUploadParams<'a> {
    pub client: &'a ConnectClient,
    pub org: &'a str,
    pub project: &'a str,
    pub runtime_id: &'a str,
    pub runtime_version: &'a str,
    pub cohort_id: &'a str,
    pub name: Option<&'a str>,
    pub description: Option<&'a str>,
    pub tags: &'a [String],
    pub activate: bool,
    pub max_failures: Option<u32>,
}

fn after_upload_request(
    name: String,
    cohort_id: &str,
    runtime_id: &str,
    description: Option<&str>,
    tags: &[String],
    max_failures: Option<u32>,
) -> CreateDeploymentRequest {
    CreateDeploymentRequest {
        deployment: CreateDeploymentParams {
            name,
            cohort_id: cohort_id.to_string(),
            runtime_id: runtime_id.to_string(),
            description: description.map(|s| s.to_string()),
            filter_tags: tags.to_vec(),
            max_failures,
        },
    }
}

/// Deploy after a successful upload. Called from upload.rs when --deploy-* flags are present.
pub async fn deploy_after_upload(params: &DeployAfterUploadParams<'_>) -> Result<()> {
    let DeployAfterUploadParams {
        client,
        org,
        project,
        runtime_id,
        runtime_version,
        cohort_id,
        name,
        description,
        tags,
        activate,
        max_failures,
    } = params;
    let deploy_name = name.map(|s| s.to_string()).unwrap_or_else(|| {
        let timestamp = Utc::now().format("%Y%m%d-%H%M%S");
        format!("{runtime_version}-{timestamp}")
    });

    print_info(
        &format!("Creating deployment '{deploy_name}'..."),
        OutputLevel::Normal,
    );

    let req = after_upload_request(
        deploy_name.clone(),
        cohort_id,
        runtime_id,
        *description,
        tags,
        *max_failures,
    );

    let deployment = create_checked(client, org, project, &req).await?;

    let final_status = if *activate {
        print_info("Activating deployment...", OutputLevel::Normal);
        match client
            .activate_deployment(org, project, &deployment.id)
            .await
        {
            Ok(activated) => activated.status,
            Err(e) => {
                print_warning(
                    &format!(
                        "Activation failed: {e}\n  \
                         Deployment is still in draft. Activate manually or investigate the error."
                    ),
                    OutputLevel::Normal,
                );
                deployment.status.clone()
            }
        }
    } else {
        deployment.status.clone()
    };

    if is_json_output_active() {
        emit_json_event(&json!({
            "event": "deployed",
            "deployment_id": deployment.id,
            "deployment_name": deploy_name,
            "cohort_id": cohort_id,
            "status": final_status,
        }));
    } else {
        print_success(
            &format!(
                "Deployment '{}' created (id: {})",
                deploy_name, deployment.id
            ),
            OutputLevel::Normal,
        );
        println!("  Status: {final_status}");
    }

    Ok(())
}

/// Validate that --deploy-* flags are consistent. Called from upload before execution.
pub fn validate_deploy_flags(
    deploy_cohort: &Option<String>,
    deploy_name: &Option<String>,
    deploy_tags: &[String],
    deploy_activate: bool,
    deploy_max_failures: Option<u32>,
) -> Result<()> {
    if deploy_cohort.is_none()
        && (deploy_name.is_some()
            || !deploy_tags.is_empty()
            || deploy_activate
            || deploy_max_failures.is_some())
    {
        anyhow::bail!(
            "--deploy-cohort is required when using --deploy-name, --deploy-tag, --deploy-activate, or --deploy-max-failures"
        );
    }
    Ok(())
}

fn prompt_select_runtime(runtimes: &[RuntimeListItem]) -> Result<RuntimeListItem> {
    println!("\nSelect a runtime:");
    for (i, rt) in runtimes.iter().enumerate() {
        let display = rt.display_version.as_deref().unwrap_or(&rt.version);
        println!(
            "  [{}] {} (id: {}, status: {})",
            i + 1,
            display,
            rt.id,
            rt.status
        );
    }
    eprint!("\nEnter number (1-{}): ", runtimes.len());

    let mut input = String::new();
    std::io::stdin()
        .read_line(&mut input)
        .context("Failed to read input")?;

    let choice: usize = input.trim().parse().context("Invalid number")?;

    if choice < 1 || choice > runtimes.len() {
        anyhow::bail!("Selection out of range");
    }

    Ok(runtimes[choice - 1].clone())
}

fn prompt_select_cohort(cohorts: &[CohortInfo]) -> Result<CohortInfo> {
    println!("\nSelect a cohort:");
    for (i, cohort) in cohorts.iter().enumerate() {
        println!("  [{}] {} (id: {})", i + 1, cohort.name, cohort.id);
    }
    eprint!("\nEnter number (1-{}): ", cohorts.len());

    let mut input = String::new();
    std::io::stdin()
        .read_line(&mut input)
        .context("Failed to read input")?;

    let choice: usize = input.trim().parse().context("Invalid number")?;

    if choice < 1 || choice > cohorts.len() {
        anyhow::bail!("Selection out of range");
    }

    Ok(cohorts[choice - 1].clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn deploy_cmd(max_failures: Option<u32>) -> ConnectDeployCommand {
        ConnectDeployCommand {
            org: "o".into(),
            project: "p".into(),
            runtime: Some("r".into()),
            cohort: Some("c".into()),
            name: None,
            description: None,
            tags: vec![],
            activate: false,
            max_failures,
            profile: None,
            output: OutputFormat::Human,
        }
    }

    fn body(cmd: &ConnectDeployCommand) -> serde_json::Value {
        serde_json::to_value(cmd.build_request("n".into(), "c".into(), "r".into())).unwrap()
    }

    #[test]
    fn deploy_max_failures_one_is_sent_in_the_body() {
        assert_eq!(
            body(&deploy_cmd(Some(1)))["deployment"]["max_failures"],
            serde_json::json!(1)
        );
    }

    #[test]
    fn deploy_max_failures_omitted_sends_no_key() {
        let v = body(&deploy_cmd(None));
        assert!(v["deployment"].get("max_failures").is_none(), "{v}");
    }

    #[tokio::test]
    async fn deploy_max_failures_zero_fails_locally_naming_the_flag() {
        // Fails before the login lookup, so no request can have been built.
        let err = deploy_cmd(Some(0)).execute().await.unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("--max-failures"), "{msg}");
        assert!(!msg.contains("Not logged in"), "{msg}");
    }

    #[tokio::test]
    async fn deploy_max_failures_above_limit_fails_locally_naming_the_flag() {
        let err = deploy_cmd(Some(1_000_001)).execute().await.unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("--max-failures"), "{msg}");
        assert!(msg.contains("between 1 and 1000000"), "{msg}");
    }

    fn after_upload_body(max_failures: Option<u32>) -> serde_json::Value {
        serde_json::to_value(after_upload_request(
            "n".into(),
            "c",
            "r",
            None,
            &[],
            max_failures,
        ))
        .unwrap()
    }

    #[test]
    fn upload_max_failures_one_is_sent_in_the_body() {
        assert_eq!(
            after_upload_body(Some(1))["deployment"]["max_failures"],
            serde_json::json!(1)
        );
    }

    #[test]
    fn upload_max_failures_omitted_sends_no_key() {
        let v = after_upload_body(None);
        assert!(v["deployment"].get("max_failures").is_none(), "{v}");
    }

    #[test]
    fn validate_deploy_flags_no_flags_is_ok() {
        assert!(validate_deploy_flags(&None, &None, &[], false, None).is_ok());
    }

    #[test]
    fn validate_deploy_flags_cohort_only_is_ok() {
        assert!(validate_deploy_flags(&Some("id".into()), &None, &[], false, None).is_ok());
    }

    #[test]
    fn validate_deploy_flags_all_flags_with_cohort_is_ok() {
        assert!(validate_deploy_flags(
            &Some("id".into()),
            &Some("name".into()),
            &["tag1".into()],
            true,
            Some(2)
        )
        .is_ok());
    }

    #[test]
    fn validate_deploy_flags_name_without_cohort_errors() {
        let result = validate_deploy_flags(&None, &Some("name".into()), &[], false, None);
        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("--deploy-cohort is required"));
    }

    #[test]
    fn validate_deploy_flags_tags_without_cohort_errors() {
        let result = validate_deploy_flags(&None, &None, &["tag".into()], false, None);
        assert!(result.is_err());
    }

    #[test]
    fn validate_deploy_flags_activate_without_cohort_errors() {
        let result = validate_deploy_flags(&None, &None, &[], true, None);
        assert!(result.is_err());
    }

    #[test]
    fn validate_deploy_flags_max_failures_without_cohort_errors_naming_the_flag() {
        let err = validate_deploy_flags(&None, &None, &[], false, Some(3)).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("--deploy-cohort is required"), "{msg}");
        assert!(msg.contains("--deploy-max-failures"), "{msg}");
    }

    #[test]
    fn validate_deploy_flags_max_failures_with_cohort_is_ok() {
        assert!(validate_deploy_flags(&Some("id".into()), &None, &[], false, Some(3)).is_ok());
    }
}
