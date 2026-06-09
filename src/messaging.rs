use crate::VaultApp;
use crate::authorization;
use crate::failures::{VaultError, VaultErrorKind};
use crate::operations;
use crate::schema::{
    SessionContext, TempAuthGrant, TempAuthProof, VaultPermission, VaultRequest, VaultResponse,
};
use serde_json::{Value, json};

struct RpcAuthCheck<'a> {
    request_id: &'a str,
    op: &'a str,
    app_id: &'a str,
    network_id: &'a Option<u64>,
    manifest_hash: &'a Option<String>,
    permission: VaultPermission,
    proof: &'a TempAuthProof,
    payload: &'a Value,
}

fn ensure_official_shell(session: &SessionContext) -> Result<(), VaultError> {
    if session.is_official_shell() {
        Ok(())
    } else {
        Err(VaultError::denied(
            "this operation is only available to the official weeb-3 shell session",
        ))
    }
}

async fn require_auth(
    app: &VaultApp,
    session: &SessionContext,
    check: RpcAuthCheck<'_>,
) -> Result<TempAuthGrant, VaultError> {
    ensure_official_shell(session)?;
    let public_key_hex = check.proof.public_key_hex.clone();
    let request_id = check.request_id.to_string();
    let grant = authorization::require_temp_auth_permission(
        &app.storage,
        &app.config,
        authorization::TempAuthPermissionCheck {
            client_origin: &session.client_origin,
            request_id: check.request_id,
            op: check.op,
            app_id: check.app_id,
            network_id: check.network_id,
            manifest_hash: check.manifest_hash,
            permission: check.permission,
            proof: check.proof,
            payload: check.payload,
        },
    )
    .await?;
    app.remember_temp_auth_request(&public_key_hex, &request_id)?;
    Ok(grant)
}

fn require_network_id(network_id: Option<u64>, op: &str) -> Result<u64, VaultError> {
    match network_id {
        Some(0) => Err(VaultError::denied(format!(
            "{op} requires a nonzero networkId"
        ))),
        Some(network_id) => Ok(network_id),
        None => Err(VaultError::denied(format!("{op} requires networkId"))),
    }
}

fn optional_network_id(network_id: Option<u64>, op: &str) -> Result<Option<u64>, VaultError> {
    match network_id {
        Some(0) => Err(VaultError::denied(format!(
            "{op} requires a nonzero networkId when networkId is provided"
        ))),
        value => Ok(value),
    }
}

async fn dispatch_result(
    app: &VaultApp,
    session: &SessionContext,
    request: VaultRequest,
) -> Result<Value, VaultError> {
    match request {
        VaultRequest::Ping { .. } => {
            Ok(json!({ "pong": true, "protocol": crate::schema::VAULT_PROTOCOL_VERSION }))
        }

        VaultRequest::AuthorizeTempAuth { grant, .. } => {
            ensure_official_shell(session)?;
            if let Some(build_id) = &grant.shell_build_id
                && !app.config.trusted_shell_build_ids.is_empty()
                && !app
                    .config
                    .trusted_shell_build_ids
                    .iter()
                    .any(|id| id == build_id)
            {
                return Err(VaultError::denied(format!(
                    "untrusted shell build id: {build_id}"
                )));
            }
            let grant = authorization::authorize_temp_auth(
                &app.storage,
                &app.config,
                &session.client_origin,
                grant,
            )
            .await?;
            serde_json::to_value(grant)
                .map_err(|e| VaultError::internal(format!("temp auth grant encode failed: {e:?}")))
        }

        VaultRequest::RevokeTempAuth { public_key_hex, .. } => {
            ensure_official_shell(session)?;
            let grant = authorization::revoke_temp_auth(&app.storage, &public_key_hex).await?;
            serde_json::to_value(grant)
                .map_err(|e| VaultError::internal(format!("temp auth revoke encode failed: {e:?}")))
        }

        VaultRequest::GetBatchState { .. } => Ok(json!({
            "walletScoped": true,
            "networkScoped": true,
            "message": "batch state is wallet-and-network-scoped; use checkBatchState with temp-auth and networkId"
        })),

        VaultRequest::CheckBatchState {
            request_id,
            app_id,
            network_id,
            manifest_hash,
            auth: proof,
        } => {
            let network_id = require_network_id(network_id, "checkBatchState")?;
            let auth_network_id = Some(network_id);
            let payload = json!({ "networkId": network_id });
            let grant = require_auth(
                app,
                session,
                RpcAuthCheck {
                    request_id: &request_id,
                    op: "checkBatchState",
                    app_id: &app_id,
                    network_id: &auth_network_id,
                    manifest_hash: &manifest_hash,
                    permission: VaultPermission::CheckBatch,
                    proof: &proof,
                    payload: &payload,
                },
            )
            .await?;
            operations::check_batch_state(&app.storage, &grant.wallet_address_hex, network_id).await
        }

        VaultRequest::PrepareBatchPurchase {
            request_id,
            app_id,
            network_id,
            manifest_hash,
            auth: proof,
            depth,
            validity_days,
        } => {
            let network_id = require_network_id(network_id, "prepareBatchPurchase")?;
            let auth_network_id = Some(network_id);
            let payload =
                json!({ "networkId": network_id, "depth": depth, "validityDays": validity_days });
            let grant = require_auth(
                app,
                session,
                RpcAuthCheck {
                    request_id: &request_id,
                    op: "prepareBatchPurchase",
                    app_id: &app_id,
                    network_id: &auth_network_id,
                    manifest_hash: &manifest_hash,
                    permission: VaultPermission::BatchOwner,
                    proof: &proof,
                    payload: &payload,
                },
            )
            .await?;
            operations::prepare_batch_purchase(
                &app.storage,
                &grant.wallet_address_hex,
                network_id,
                depth,
                validity_days,
            )
            .await
        }

        VaultRequest::CommitBatchPurchase {
            request_id,
            app_id,
            network_id,
            manifest_hash,
            auth: proof,
            batch_id_hex,
            batch_bucket_limit,
            batch_depth,
            batch_valid_until_ms,
        } => {
            let network_id = require_network_id(network_id, "commitBatchPurchase")?;
            let auth_network_id = Some(network_id);
            let payload = json!({
                "networkId": network_id,
                "batchIdHex": batch_id_hex,
                "batchBucketLimit": batch_bucket_limit,
                "batchDepth": batch_depth,
                "batchValidUntilMs": batch_valid_until_ms
            });
            let grant = require_auth(
                app,
                session,
                RpcAuthCheck {
                    request_id: &request_id,
                    op: "commitBatchPurchase",
                    app_id: &app_id,
                    network_id: &auth_network_id,
                    manifest_hash: &manifest_hash,
                    permission: VaultPermission::BatchOwner,
                    proof: &proof,
                    payload: &payload,
                },
            )
            .await?;
            operations::commit_batch_purchase(
                &app.storage,
                &grant.wallet_address_hex,
                network_id,
                batch_id_hex,
                batch_bucket_limit,
                batch_depth,
                batch_valid_until_ms,
            )
            .await
            .inspect(|_| app.clear_stamp_signer_cache())
        }

        VaultRequest::EnsureFeedOwner {
            request_id,
            app_id,
            network_id,
            manifest_hash,
            auth: proof,
        } => {
            let auth_network_id = optional_network_id(network_id, "ensureFeedOwner")?;
            let payload = json!({});
            let grant = require_auth(
                app,
                session,
                RpcAuthCheck {
                    request_id: &request_id,
                    op: "ensureFeedOwner",
                    app_id: &app_id,
                    network_id: &auth_network_id,
                    manifest_hash: &manifest_hash,
                    permission: VaultPermission::FeedOwner,
                    proof: &proof,
                    payload: &payload,
                },
            )
            .await?;
            operations::ensure_feed_owner(&app.storage, &grant.wallet_address_hex).await
        }

        VaultRequest::LoadFeedOwner {
            request_id,
            app_id,
            network_id,
            manifest_hash,
            auth: proof,
        } => {
            let auth_network_id = optional_network_id(network_id, "loadFeedOwner")?;
            let payload = json!({});
            let grant = require_auth(
                app,
                session,
                RpcAuthCheck {
                    request_id: &request_id,
                    op: "loadFeedOwner",
                    app_id: &app_id,
                    network_id: &auth_network_id,
                    manifest_hash: &manifest_hash,
                    permission: VaultPermission::FeedOwner,
                    proof: &proof,
                    payload: &payload,
                },
            )
            .await?;
            operations::load_feed_owner(&app.storage, &grant.wallet_address_hex).await
        }

        VaultRequest::StampChunk {
            request_id,
            app_id,
            network_id,
            manifest_hash,
            auth: proof,
            chunk_address_hex,
        } => {
            let network_id = require_network_id(network_id, "stampChunk")?;
            let auth_network_id = Some(network_id);
            let payload = json!({ "networkId": network_id, "chunkAddressHex": chunk_address_hex });
            let grant = require_auth(
                app,
                session,
                RpcAuthCheck {
                    request_id: &request_id,
                    op: "stampChunk",
                    app_id: &app_id,
                    network_id: &auth_network_id,
                    manifest_hash: &manifest_hash,
                    permission: VaultPermission::StampChunk,
                    proof: &proof,
                    payload: &payload,
                },
            )
            .await?;
            operations::stamp_chunk_with_cache(
                &app.storage,
                &app.stamp_signer_cache,
                &grant.wallet_address_hex,
                network_id,
                chunk_address_hex,
            )
            .await
        }

        VaultRequest::ResetStamp {
            request_id,
            app_id,
            network_id,
            manifest_hash,
            auth: proof,
        } => {
            let network_id = require_network_id(network_id, "resetStamp")?;
            let auth_network_id = Some(network_id);
            let payload = json!({ "networkId": network_id });
            let grant = require_auth(
                app,
                session,
                RpcAuthCheck {
                    request_id: &request_id,
                    op: "resetStamp",
                    app_id: &app_id,
                    network_id: &auth_network_id,
                    manifest_hash: &manifest_hash,
                    permission: VaultPermission::ResetStamp,
                    proof: &proof,
                    payload: &payload,
                },
            )
            .await?;
            operations::reset_stamp(&app.storage, &grant.wallet_address_hex, network_id).await
        }

        VaultRequest::CreateFeedUpdateSocWithStamp {
            request_id,
            app_id,
            network_id,
            manifest_hash,
            auth: proof,
            topic,
            feed_index,
            wrapped_content_b64,
        } => {
            let network_id = require_network_id(network_id, "createFeedUpdateSocWithStamp")?;
            let auth_network_id = Some(network_id);
            let payload = json!({
                "networkId": network_id,
                "topic": topic,
                "feedIndex": feed_index,
                "wrappedContentB64": wrapped_content_b64
            });
            let grant = require_auth(
                app,
                session,
                RpcAuthCheck {
                    request_id: &request_id,
                    op: "createFeedUpdateSocWithStamp",
                    app_id: &app_id,
                    network_id: &auth_network_id,
                    manifest_hash: &manifest_hash,
                    permission: VaultPermission::SocSign,
                    proof: &proof,
                    payload: &payload,
                },
            )
            .await?;
            if !grant.permissions.contains(&VaultPermission::StampChunk) {
                return Err(VaultError::denied(
                    "createFeedUpdateSocWithStamp also requires stampChunk permission",
                ));
            }
            authorization::require_topic(&grant, &topic)?;
            operations::create_feed_update_soc_with_stamp(
                &app.storage,
                &grant.wallet_address_hex,
                network_id,
                topic,
                feed_index,
                wrapped_content_b64,
            )
            .await
        }

        VaultRequest::PutMigratedSecrets {
            request_id,
            app_id,
            network_id,
            manifest_hash,
            auth: proof,
            batch_id_hex,
            batch_owner_key_hex,
            batch_bucket_limit,
            feed_owner_key_hex,
        } => {
            let network_id = require_network_id(network_id, "putMigratedSecrets")?;
            let auth_network_id = Some(network_id);
            let payload = json!({
                "networkId": network_id,
                "batchIdHex": batch_id_hex,
                "batchOwnerKeyHex": batch_owner_key_hex,
                "batchBucketLimit": batch_bucket_limit,
                "feedOwnerKeyHex": feed_owner_key_hex
            });
            let grant = require_auth(
                app,
                session,
                RpcAuthCheck {
                    request_id: &request_id,
                    op: "putMigratedSecrets",
                    app_id: &app_id,
                    network_id: &auth_network_id,
                    manifest_hash: &manifest_hash,
                    permission: VaultPermission::MigrateSecrets,
                    proof: &proof,
                    payload: &payload,
                },
            )
            .await?;
            if app.config.require_confirm_for_migration
                && !crate::document::confirm(
                    "Move existing weeb-3 private batch/feed keys into weeb-3-secure? The vault will store them and the old origin should delete them after success.",
                )
            {
                return Err(VaultError::denied("migration was cancelled"));
            }
            operations::put_migrated_secrets(
                &app.storage,
                &grant.wallet_address_hex,
                network_id,
                batch_id_hex,
                batch_owner_key_hex,
                batch_bucket_limit,
                feed_owner_key_hex,
            )
            .await
            .inspect(|_| app.clear_stamp_signer_cache())
        }
    }
}

pub async fn dispatch(
    app: &VaultApp,
    session: &SessionContext,
    request: VaultRequest,
) -> VaultResponse {
    let request_id = request.request_id().to_string();
    match dispatch_result(app, session, request).await {
        Ok(result) => VaultResponse::Ok { request_id, result },
        Err(error) => match error.kind {
            VaultErrorKind::Denied => VaultResponse::Denied {
                request_id,
                reason: error.message,
            },
            VaultErrorKind::NotFound => VaultResponse::NotFound { request_id },
            VaultErrorKind::Internal => VaultResponse::InternalError {
                request_id,
                message: error.message,
            },
        },
    }
}
