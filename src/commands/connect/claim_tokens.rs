use anyhow::{Context, Result};
use chrono::{DateTime, Datelike, NaiveDate, SecondsFormat, Timelike, Utc};

use crate::commands::connect::client::{
    self, CohortInfo, ConnectClient, CreateClaimTokenParams, CreateClaimTokenRequest, ProjectInfo,
};
use crate::utils::output::{print_info, print_success, OutputLevel};

pub struct ConnectClaimTokensListCommand {
    pub org: String,
    pub profile: Option<String>,
}

impl ConnectClaimTokensListCommand {
    pub async fn execute(&self) -> Result<()> {
        let config = client::load_config()?
            .ok_or_else(|| anyhow::anyhow!("Not logged in. Run 'avocado connect auth login'"))?;
        let (_, profile) = config.resolve_profile(self.profile.as_deref(), Some(&self.org))?;
        let client = ConnectClient::from_profile(profile)?;

        let tokens = client.list_claim_tokens(&self.org).await?;

        if tokens.is_empty() {
            print_info(
                &format!("No claim tokens found in org '{}'.", self.org),
                OutputLevel::Normal,
            );
            return Ok(());
        }

        let max_name = tokens
            .iter()
            .map(|t| t.name.as_deref().unwrap_or("-").len())
            .max()
            .unwrap_or(0)
            .max(4);

        let max_id = tokens.iter().map(|t| t.id.len()).max().unwrap_or(0).max(2);

        println!(
            "{:<name_w$}  {:<id_w$}  EXPIRES",
            "NAME",
            "ID",
            name_w = max_name,
            id_w = max_id
        );
        for token in &tokens {
            println!(
                "{:<name_w$}  {:<id_w$}  {}",
                token.name.as_deref().unwrap_or("-"),
                token.id,
                format_expiry(token.expires_at.as_deref()),
                name_w = max_name,
                id_w = max_id,
            );
        }

        Ok(())
    }
}

pub struct ConnectClaimTokensCreateCommand {
    pub org: String,
    pub project: Option<String>,
    pub cohort: Option<String>,
    pub name: String,
    pub tags: Vec<String>,
    pub max_uses: Option<i64>,
    pub no_expiration: bool,
    pub expires_at: Option<DateTime<Utc>>,
    pub profile: Option<String>,
}

impl ConnectClaimTokensCreateCommand {
    pub async fn execute(&self) -> Result<()> {
        if let Some(expires) = self.expires_at {
            check_expiry_in_future(expires, Utc::now())?;
        }

        let config = client::load_config()?
            .ok_or_else(|| anyhow::anyhow!("Not logged in. Run 'avocado connect auth login'"))?;
        let (_, profile) = config.resolve_profile(self.profile.as_deref(), Some(&self.org))?;
        let client = ConnectClient::from_profile(profile)?;

        // Select project → cohort (interactive if flags not provided)
        let selected_cohort = self.resolve_cohort(&client).await?;

        // Check again: the expiry can pass while the selection prompt is open.
        if let Some(expires) = self.expires_at {
            check_expiry_in_future(expires, Utc::now())?;
        }

        // Neither flag: omit expires_at and Connect sets 1 year after creation.
        let expires_at = resolve_expires_at(self.no_expiration, self.expires_at);

        let req = CreateClaimTokenRequest {
            claim_token: CreateClaimTokenParams {
                name: self.name.clone(),
                cohort_id: selected_cohort.as_ref().map(|c| c.id.clone()),
                max_uses: self.max_uses,
                expires_at,
                tags: self.tags.clone(),
                kind: None,
            },
        };

        let token = client.create_claim_token(&self.org, &req).await?;

        print_success(
            &format!("Created claim token '{}' (id: {})", self.name, token.id),
            OutputLevel::Normal,
        );

        if let Some(ref cohort) = selected_cohort {
            if cohort.name.is_empty() {
                println!("  Cohort:  {}", cohort.id);
            } else {
                println!("  Cohort:  {} ({})", cohort.name, cohort.id);
            }
        }
        if !self.tags.is_empty() {
            println!("  Tags:    {}", self.tags.join(", "));
        }
        println!("  Expires: {}", format_expiry(token.expires_at.as_deref()));

        // The raw token is only shown on creation
        if let Some(ref raw_token) = token.token {
            println!("\nToken value (save this, it cannot be retrieved later):");
            println!("  {}", raw_token);
        }

        Ok(())
    }

    async fn resolve_cohort(&self, client: &ConnectClient) -> Result<Option<CohortInfo>> {
        // If --cohort provided directly, use it as-is (API validates the ID)
        if let Some(ref cohort_flag) = self.cohort {
            return Ok(Some(CohortInfo {
                id: cohort_flag.clone(),
                name: String::new(),
            }));
        }

        // Interactive: select project then cohort
        let projects = client.list_projects(&self.org).await?;

        if projects.is_empty() {
            print_info(
                "No projects found. The claim token will be org-scoped.",
                OutputLevel::Normal,
            );
            return Ok(None);
        }

        let selected_project = if let Some(ref proj_flag) = self.project {
            projects
                .iter()
                .find(|p| p.id == *proj_flag)
                .cloned()
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "Project '{}' not found. Available: {}",
                        proj_flag,
                        projects
                            .iter()
                            .map(|p| p.name.as_str())
                            .collect::<Vec<_>>()
                            .join(", ")
                    )
                })?
        } else if projects.len() == 1 {
            let proj = projects[0].clone();
            print_info(
                &format!("Auto-selected project: {} ({})", proj.name, proj.id),
                OutputLevel::Normal,
            );
            proj
        } else {
            prompt_select_project(&projects)?
        };

        let cohorts = client.list_cohorts(&self.org, &selected_project.id).await?;

        if cohorts.is_empty() {
            anyhow::bail!(
                "No cohorts found in project '{}'. Create a cohort first, or use --cohort to specify one directly.",
                selected_project.name
            );
        }

        let selected_cohort = if cohorts.len() == 1 {
            let cohort = cohorts[0].clone();
            print_info(
                &format!("Auto-selected cohort: {} ({})", cohort.name, cohort.id),
                OutputLevel::Normal,
            );
            cohort
        } else {
            prompt_select_cohort(&cohorts)?
        };

        Ok(Some(selected_cohort))
    }
}

pub struct ConnectClaimTokensDeleteCommand {
    pub org: String,
    pub id: String,
    pub yes: bool,
    pub profile: Option<String>,
}

impl ConnectClaimTokensDeleteCommand {
    pub async fn execute(&self) -> Result<()> {
        if !self.yes {
            eprint!(
                "Are you sure you want to delete claim token '{}'? This cannot be undone. [y/N]: ",
                self.id
            );
            let mut input = String::new();
            std::io::stdin().read_line(&mut input)?;
            if !input.trim().eq_ignore_ascii_case("y") {
                println!("Cancelled.");
                return Ok(());
            }
        }

        let config = client::load_config()?
            .ok_or_else(|| anyhow::anyhow!("Not logged in. Run 'avocado connect auth login'"))?;
        let (_, profile) = config.resolve_profile(self.profile.as_deref(), Some(&self.org))?;
        let client = ConnectClient::from_profile(profile)?;

        client.delete_claim_token(&self.org, &self.id).await?;

        print_success(
            &format!("Deleted claim token '{}'.", self.id),
            OutputLevel::Normal,
        );

        Ok(())
    }
}

/// Parses `--expires-at`. Accepts `YYYY-MM-DD` (23:59:59 UTC that day) or an
/// RFC 3339 timestamp, which is converted to UTC.
pub fn parse_expires_at(s: &str) -> Result<DateTime<Utc>, String> {
    let parsed = match NaiveDate::parse_from_str(s, "%Y-%m-%d") {
        Ok(date) => date
            .and_hms_opt(23, 59, 59)
            .ok_or_else(|| format!("'{s}' is not a valid date"))?
            .and_utc(),
        Err(_) => DateTime::parse_from_rfc3339(s)
            .map(|dt| dt.with_timezone(&Utc))
            .map_err(|_| {
                format!(
                    "'{s}' is not a valid date. Use YYYY-MM-DD or an RFC 3339 timestamp such as 2027-01-31T12:00:00Z"
                )
            })?,
    };
    // Whole seconds only: this is the value that is checked and sent.
    let parsed = parsed.with_nanosecond(0).unwrap_or(parsed);
    // Year 2099 and later reads as "never" in Connect and in `list`.
    if parsed.year() >= NEVER_YEAR {
        return Err(format!(
            "'{s}' is too far in the future. Use --no-expiration for a token that does not expire"
        ));
    }
    Ok(parsed)
}

/// The value `--no-expiration` sends. Connect and this CLI show it as "never".
pub const NO_EXPIRATION: &str = "2099-12-31T23:59:59Z";

/// An expiry in this year or later is shown as "never".
const NEVER_YEAR: i32 = 2099;

/// The `expires_at` to send: the no-expiration value, the given date, or
/// `None` so that Connect applies its default of 1 year after creation.
pub fn resolve_expires_at(
    no_expiration: bool,
    expires_at: Option<DateTime<Utc>>,
) -> Option<String> {
    if no_expiration {
        return Some(NO_EXPIRATION.to_string());
    }
    expires_at.map(|e| e.to_rfc3339_opts(SecondsFormat::Secs, true))
}

/// Connect rejects an expiry that is not in the future. Check it here first
/// so older servers without that check do not create a dead token.
pub fn check_expiry_in_future(expires: DateTime<Utc>, now: DateTime<Utc>) -> Result<()> {
    if expires <= now {
        anyhow::bail!(
            "--expires-at {} is not in the future (now: {})",
            expires.format("%Y-%m-%d %H:%M:%S UTC"),
            now.format("%Y-%m-%d %H:%M:%S UTC")
        );
    }
    Ok(())
}

/// Formats an `expires_at` value from Connect. No value, or a UTC year of
/// 2099 or later, means the token does not expire. A value that does not
/// parse is shown as is.
pub fn format_expiry(value: Option<&str>) -> String {
    let Some(raw) = value else {
        return "never".to_string();
    };
    match DateTime::parse_from_rfc3339(raw) {
        Ok(dt) => {
            let utc = dt.with_timezone(&Utc);
            if utc.year() >= NEVER_YEAR {
                "never".to_string()
            } else {
                utc.format("%Y-%m-%d %H:%M:%S UTC").to_string()
            }
        }
        Err(_) => raw.to_string(),
    }
}

fn prompt_select_project(projects: &[ProjectInfo]) -> Result<ProjectInfo> {
    println!("\nSelect a project:");
    for (i, proj) in projects.iter().enumerate() {
        println!("  [{}] {} (id: {})", i + 1, proj.name, proj.id);
    }
    eprint!("\nEnter number (1-{}): ", projects.len());

    let mut input = String::new();
    std::io::stdin()
        .read_line(&mut input)
        .context("Failed to read input")?;

    let choice: usize = input.trim().parse().context("Invalid number")?;

    if choice < 1 || choice > projects.len() {
        anyhow::bail!("Selection out of range");
    }

    Ok(projects[choice - 1].clone())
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
    use chrono::TimeZone;

    fn utc(y: i32, mo: u32, d: u32, h: u32, mi: u32, s: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(y, mo, d, h, mi, s).unwrap()
    }

    #[test]
    fn date_only_means_end_of_day_utc() {
        assert_eq!(
            parse_expires_at("2027-01-31").unwrap(),
            utc(2027, 1, 31, 23, 59, 59)
        );
    }

    #[test]
    fn rfc3339_with_offset_is_converted_to_utc() {
        assert_eq!(
            parse_expires_at("2027-01-31T20:00:00-05:00").unwrap(),
            utc(2027, 2, 1, 1, 0, 0)
        );
        assert_eq!(
            parse_expires_at("2027-01-31T12:00:00Z").unwrap(),
            utc(2027, 1, 31, 12, 0, 0)
        );
    }

    #[test]
    fn invalid_input_is_rejected() {
        for bad in [
            "",
            "tomorrow",
            "2027-13-01",
            "2027-02-30",
            "31/01/2027",
            "2027-01-31 12:00",
        ] {
            let err = parse_expires_at(bad).unwrap_err();
            assert!(err.contains("YYYY-MM-DD"), "{bad}: {err}");
        }
    }

    #[test]
    fn sent_value_has_seconds_and_z() {
        let parsed = parse_expires_at("2027-01-31T20:00:00.123456-05:00").unwrap();
        assert_eq!(
            parsed.to_rfc3339_opts(SecondsFormat::Secs, true),
            "2027-02-01T01:00:00Z"
        );
    }

    #[test]
    fn past_or_present_expiry_is_rejected() {
        let now = utc(2026, 12, 2, 12, 0, 0);
        assert!(check_expiry_in_future(utc(2026, 12, 1, 23, 59, 59), now).is_err());
        assert!(check_expiry_in_future(now, now).is_err());
        assert!(check_expiry_in_future(utc(2026, 12, 2, 12, 0, 1), now).is_ok());
        // Date-only for today is still in the future until 23:59:59 UTC.
        let today = parse_expires_at("2026-12-02").unwrap();
        assert!(check_expiry_in_future(today, now).is_ok());
    }

    #[test]
    fn never_for_missing_or_2099() {
        assert_eq!(format_expiry(None), "never");
        assert_eq!(format_expiry(Some("2099-12-31T23:59:59Z")), "never");
        assert_eq!(format_expiry(Some("2099-12-31T23:59:59.000000Z")), "never");
        assert_eq!(format_expiry(Some("2150-01-01T00:00:00Z")), "never");
    }

    #[test]
    fn normal_expiry_is_formatted_in_utc() {
        assert_eq!(
            format_expiry(Some("2027-12-02T10:30:00.000000Z")),
            "2027-12-02 10:30:00 UTC"
        );
        assert_eq!(
            format_expiry(Some("2027-12-02T23:30:00-02:00")),
            "2027-12-03 01:30:00 UTC"
        );
        // 2098 is a real date, not "never".
        assert_eq!(
            format_expiry(Some("2098-12-31T23:59:59Z")),
            "2098-12-31 23:59:59 UTC"
        );
    }

    #[test]
    fn unparseable_expiry_is_shown_raw() {
        assert_eq!(format_expiry(Some("soon")), "soon");
    }

    #[test]
    fn create_params_serialize_expires_at_only_when_set() {
        let mut params = CreateClaimTokenParams {
            name: "t".to_string(),
            cohort_id: None,
            max_uses: None,
            expires_at: None,
            tags: vec![],
            kind: None,
        };
        let json = serde_json::to_value(&params).unwrap();
        assert!(json.get("expires_at").is_none());

        params.expires_at = Some("2027-01-31T23:59:59Z".to_string());
        let json = serde_json::to_value(&params).unwrap();
        assert_eq!(json["expires_at"], "2027-01-31T23:59:59Z");
    }

    #[test]
    fn year_2099_and_later_is_rejected() {
        for far in ["2099-01-01", "2100-06-30", "2099-03-01T00:00:00Z"] {
            let err = parse_expires_at(far).unwrap_err();
            assert!(err.contains("--no-expiration"), "{far}: {err}");
        }
        assert!(parse_expires_at("2098-12-31").is_ok());
    }

    #[test]
    fn resolve_expires_at_covers_each_flag() {
        assert_eq!(
            resolve_expires_at(true, None).as_deref(),
            Some(NO_EXPIRATION)
        );
        assert_eq!(
            resolve_expires_at(false, Some(utc(2027, 1, 31, 23, 59, 59))).as_deref(),
            Some("2027-01-31T23:59:59Z")
        );
        assert_eq!(resolve_expires_at(false, None), None);
    }

    #[test]
    fn fractional_seconds_are_dropped_before_the_check() {
        // Checked and sent as 12:00:00Z, so it is not in the future at 12:00:00.5Z.
        let parsed = parse_expires_at("2027-01-31T12:00:00.900Z").unwrap();
        assert_eq!(parsed, utc(2027, 1, 31, 12, 0, 0));
        let now = utc(2027, 1, 31, 12, 0, 0) + chrono::Duration::milliseconds(500);
        assert!(check_expiry_in_future(parsed, now).is_err());
    }
}
