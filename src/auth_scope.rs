use crate::failures::VaultError;
use crate::schema::{TempAuthGrantInput, VaultPermission};

#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
pub(crate) fn validate_temp_auth_network_scope(
    input: &TempAuthGrantInput,
) -> Result<(), VaultError> {
    if input.network_id == Some(0) {
        return Err(VaultError::denied("networkId must be nonzero"));
    }
    let needs_network = input.permissions.iter().any(|permission| {
        matches!(
            permission,
            VaultPermission::BatchOwner
                | VaultPermission::StampChunk
                | VaultPermission::ResetStamp
                | VaultPermission::SocSign
                | VaultPermission::MigrateSecrets
                | VaultPermission::CheckBatch
        )
    });
    if needs_network && input.network_id.is_none() {
        return Err(VaultError::denied(
            "networkId is required for batch, stamp, SOC, migration, and batch-state permissions",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn grant_input(
        network_id: Option<u64>,
        permissions: Vec<VaultPermission>,
    ) -> TempAuthGrantInput {
        TempAuthGrantInput {
            app_id: "test-app".to_string(),
            network_id,
            manifest_hash: None,
            temp_auth_public_key_hex: "00".repeat(32),
            shell_build_id: None,
            shell_instance_nonce: None,
            permissions,
            allowed_topics: vec!["*".to_string()],
            ttl_ms: 1,
        }
    }

    #[test]
    fn network_scoped_temp_auth_permissions_require_network_id() {
        let input = grant_input(None, vec![VaultPermission::BatchOwner]);
        assert!(validate_temp_auth_network_scope(&input).is_err());
    }

    #[test]
    fn zero_network_id_is_not_a_valid_temp_auth_scope() {
        let input = grant_input(Some(0), vec![VaultPermission::FeedOwner]);
        assert!(validate_temp_auth_network_scope(&input).is_err());
    }

    #[test]
    fn feed_owner_only_temp_auth_can_remain_wallet_scoped() {
        let input = grant_input(None, vec![VaultPermission::FeedOwner]);
        assert!(validate_temp_auth_network_scope(&input).is_ok());
    }
}
