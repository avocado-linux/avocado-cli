use anyhow::{Context, Result};

use crate::commands::connect::client;
use crate::utils::output::{print_info, print_success, OutputLevel};
use crate::utils::update_signing::{resolve_signing_key, sign_pending_root};

pub struct ConnectTrustRotateServerKeyCommand {
    pub key: Option<String>,
    pub org: String,
    pub profile: Option<String>,
}

impl ConnectTrustRotateServerKeyCommand {
    pub async fn execute(&self) -> Result<()> {
        let config = client::load_config()?
            .context("Not logged in. Run 'avocado connect auth login' first.")?;
        let (_name, profile) = config.resolve_profile(self.profile.as_deref(), Some(&self.org))?;
        let connect = client::ConnectClient::from_profile(profile)?;

        // Check trust status to determine security level
        let status = connect.get_trust_status(&self.org).await?;

        if status.security_level < 2 {
            // Level 0/1: server-only rotation, no user signing needed
            print_info(
                &format!(
                    "Rotating server signing key for org: {} (security level {})...",
                    self.org, status.security_level
                ),
                OutputLevel::Normal,
            );

            let result = connect.rotate_server_key(&self.org).await?;

            print_success(
                &format!(
                    "\nServer signing key rotated successfully.\n  \
                     Configuration version: {}\n\n\
                     If you have provisioned device images, rebuild them to include \
                     the updated trust anchor with 'avocado connect init'.",
                    result.version
                ),
                OutputLevel::Normal,
            );
        } else {
            // Level 2: requires co-signing with user's root key
            let key_name = self.key.as_deref().ok_or_else(|| {
                anyhow::anyhow!(
                    "At security level 2, --key is required to co-sign the key rotation.\n\
                     Usage: avocado connect trust rotate-server-key --key <key-name> --org <org>"
                )
            })?;

            // The registry key, whatever its keytype. Experimental keytypes stay
            // behind the same flag as every other TUF signer.
            let signer = resolve_signing_key(Some(key_name))?.context("No signing key given")?;
            // Connect checks the co-signature against the registered Ed25519 key,
            // so refuse any other keytype before proposing: a rejected commit
            // leaves the proposal open.
            crate::utils::update_signing::ensure_connect_keytype(&signer)?;

            print_info(
                &format!(
                    "Proposing server key rotation for org: {} (security level 2)...",
                    self.org
                ),
                OutputLevel::Normal,
            );

            // Step 1: Propose
            let propose = connect.propose_rotate_server_key(&self.org).await?;
            print_info(
                &format!(
                    "Server prepared rotation (configuration version {}).",
                    propose.version
                ),
                OutputLevel::Normal,
            );

            // Step 2: Sign
            print_info(
                &format!("Signing with key: {}...", key_name),
                OutputLevel::Normal,
            );

            let sig_obj = sign_pending_root(&propose.pending_root_json, &signer)?;

            // Step 3: Commit
            print_info("Submitting signed configuration...", OutputLevel::Normal);
            let commit = connect
                .commit_rotate_server_key(&self.org, &sig_obj)
                .await?;

            print_success(
                &format!(
                    "\nServer signing key rotated successfully.\n  \
                     Configuration version: {}\n\n\
                     Existing devices will transition on next update check.\n\
                     For new manufacturing runs, rebuild device images to include the updated trust anchor.",
                    commit.version
                ),
                OutputLevel::Normal,
            );
        }

        Ok(())
    }
}
