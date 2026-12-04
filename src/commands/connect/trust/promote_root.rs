use anyhow::{Context, Result};

use crate::commands::connect::client;
use crate::utils::output::{print_info, print_success, OutputLevel};
use crate::utils::update_signing::{resolve_signing_key, sign_pending_root};

pub struct ConnectTrustPromoteRootCommand {
    pub key: String,
    pub org: String,
    pub profile: Option<String>,
}

impl ConnectTrustPromoteRootCommand {
    pub async fn execute(&self) -> Result<()> {
        let config = client::load_config()?
            .context("Not logged in. Run 'avocado connect auth login' first.")?;
        let (_name, profile) = config.resolve_profile(self.profile.as_deref(), Some(&self.org))?;
        let connect = client::ConnectClient::from_profile(profile)?;

        // The registry key, whatever its keytype. Experimental keytypes stay
        // behind the same flag as every other TUF signer.
        let signer = resolve_signing_key(Some(&self.key))?.context("No signing key given")?;
        // Connect checks the co-signature against the registered Ed25519 key,
        // so refuse any other keytype before proposing: a rejected commit
        // leaves the proposal open.
        crate::utils::update_signing::ensure_connect_keytype(&signer)?;

        print_info(
            &format!("Proposing root trust transfer for org: {}", self.org),
            OutputLevel::Normal,
        );

        // Step 1: Propose — server generates pending root.json signed by old root key
        let propose = connect.propose_promote_root(&self.org).await?;
        print_info(
            &format!(
                "Server prepared transition (configuration version {}).",
                propose.version
            ),
            OutputLevel::Normal,
        );

        // Step 2: Sign — parse pending root, extract "signed" map, JCS-canonicalize, sign
        print_info(
            &format!("Signing with key: {}...", self.key),
            OutputLevel::Normal,
        );

        let sig_obj = sign_pending_root(&propose.pending_root_json, &signer)?;

        // Step 3: Commit — send signature back to server
        print_info("Submitting signed configuration...", OutputLevel::Normal);
        let commit = connect.commit_promote_root(&self.org, &sig_obj).await?;

        print_success(
            &format!(
                "\nRoot trust promoted successfully.\n  \
                 Security level: {} (user-controlled root)\n  \
                 Configuration version: {}\n\n\
                 Existing devices will transition on next update check.\n\
                 For new manufacturing runs, rebuild device images to include the updated trust anchor.",
                commit.security_level, commit.version
            ),
            OutputLevel::Normal,
        );

        Ok(())
    }
}
