use anyhow::Result;
use serde_json::json;

use crate::commands::connect::client::{self, ConnectClient, OrgInfo};
use crate::utils::output::{print_info, OutputLevel};
use crate::utils::output_format::{emit_json_object, OutputFormat};

pub struct ConnectOrgsListCommand {
    pub profile: Option<String>,
    pub output: OutputFormat,
}

/// One org in `--output json`. `extensions` is the list of paid extensions
/// the org has, or `null` when the server does not send it (an older
/// Connect). `connect auth status` uses the same shape.
pub fn org_json(o: &OrgInfo) -> serde_json::Value {
    json!({
        "id": o.id,
        "name": o.name,
        "role": o.role,
        "extensions": o.extensions,
    })
}

/// The extensions of an org for human output: `observability, logging`, or
/// `-` for none or unknown.
pub fn extensions_text(o: &OrgInfo) -> String {
    match o.extensions.as_deref() {
        Some(list) if !list.is_empty() => list.join(", "),
        _ => "-".to_string(),
    }
}

impl ConnectOrgsListCommand {
    pub async fn execute(&self) -> Result<()> {
        let config = client::load_config()?
            .ok_or_else(|| anyhow::anyhow!("Not logged in. Run 'avocado connect auth login'"))?;
        let (_, profile) = config.resolve_profile(self.profile.as_deref(), None)?;
        let client = ConnectClient::from_profile(profile)?;

        let me = client.get_me_full().await?;

        if self.output.is_json() {
            emit_json_object(&json!({
                "organizations": me.organizations.iter().map(org_json).collect::<Vec<_>>()
            }));
            return Ok(());
        }

        if me.organizations.is_empty() {
            print_info("No organizations found.", OutputLevel::Normal);
            return Ok(());
        }

        let max_name = me
            .organizations
            .iter()
            .map(|o| o.name.len())
            .max()
            .unwrap_or(0);
        let max_role = me
            .organizations
            .iter()
            .map(|o| o.role.len())
            .max()
            .unwrap_or(0)
            .max("ROLE".len());

        println!(
            "{:<name_w$}  {:<id_w$}  {:<role_w$}  EXTENSIONS",
            "NAME",
            "ID",
            "ROLE",
            name_w = max_name,
            id_w = 36,
            role_w = max_role,
        );
        for org in &me.organizations {
            println!(
                "{:<name_w$}  {:<id_w$}  {:<role_w$}  {}",
                org.name,
                org.id,
                org.role,
                extensions_text(org),
                name_w = max_name,
                id_w = 36,
                role_w = max_role,
            );
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn org(extensions: Option<Vec<&str>>) -> OrgInfo {
        OrgInfo {
            id: "org-1".to_string(),
            name: "Acme".to_string(),
            role: "admin".to_string(),
            extensions: extensions.map(|l| l.into_iter().map(String::from).collect()),
        }
    }

    #[test]
    fn org_json_lists_the_extensions() {
        assert_eq!(
            org_json(&org(Some(vec!["observability", "logging"]))),
            json!({"id": "org-1", "name": "Acme", "role": "admin",
                   "extensions": ["observability", "logging"]})
        );
        assert_eq!(org_json(&org(Some(vec![])))["extensions"], json!([]));
    }

    #[test]
    fn org_json_extensions_are_null_when_the_server_does_not_send_them() {
        assert_eq!(org_json(&org(None))["extensions"], json!(null));
    }

    #[test]
    fn extensions_text_shows_a_dash_for_none_or_unknown() {
        assert_eq!(
            extensions_text(&org(Some(vec!["observability", "logging"]))),
            "observability, logging"
        );
        assert_eq!(extensions_text(&org(Some(vec![]))), "-");
        assert_eq!(extensions_text(&org(None)), "-");
    }
}
