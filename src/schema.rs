use serde::{Deserialize, Serialize};

pub const VAULT_PROTOCOL_VERSION: u32 = 2;
pub const DEFAULT_DB_NAME: &str = "weeb_3_secure_vault";
pub const STORE_SECRETS: &str = "secrets";
pub const STORE_TEMP_AUTH_GRANTS: &str = "temp_auth_grants";
pub const STORE_COUNTERS: &str = "counters";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultConfig {
    pub vault_origin: String,
    pub allowed_client_origins: Vec<String>,
    pub trusted_shell_build_ids: Vec<String>,
    pub require_confirm_for_temp_auth: bool,
    pub require_confirm_for_migration: bool,
    pub temp_auth_request_max_age_ms: u64,
}

impl Default for VaultConfig {
    fn default() -> Self {
        Self {
            vault_origin: "https://weeb-3-secure.github.io".to_string(),
            allowed_client_origins: vec![
                "https://lat-murmeldjur.github.io".to_string(),
                "http://localhost:8080".to_string(),
                "https://localhost:8080".to_string(),
            ],
            trusted_shell_build_ids: vec![],
            require_confirm_for_temp_auth: true,
            require_confirm_for_migration: true,
            temp_auth_request_max_age_ms: 120_000,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct VaultSecrets {
    #[serde(default)]
    pub batch_id: Vec<u8>,
    #[serde(default)]
    pub batch_owner_key: Vec<u8>,
    #[serde(default)]
    pub batch_bucket_limit: u32,
    #[serde(default)]
    pub batch_depth: Option<u8>,
    #[serde(default)]
    pub batch_valid_until_ms: Option<f64>,
    #[serde(default)]
    pub batch_purchased_at_ms: Option<f64>,
    #[serde(default)]
    pub batch_last_validity_check_ms: Option<f64>,
    #[serde(default)]
    pub feed_owner_key: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicBatchState {
    pub wallet_address_hex: Option<String>,
    pub network_id: u64,
    pub has_batch_owner: bool,
    pub has_batch: bool,
    pub batch_id_hex: Option<String>,
    pub batch_owner_address_hex: Option<String>,
    pub batch_bucket_limit: u32,
    pub batch_depth: Option<u8>,
    pub batch_valid_until_ms: Option<f64>,
    pub batch_last_validity_check_ms: Option<f64>,
    pub batch_validity_status: BatchValidityStatus,
    pub has_feed_owner: bool,
    pub feed_owner_address_hex: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum BatchValidityStatus {
    Missing,
    Unknown,
    Usable,
    Expired,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum VaultPermission {
    BatchOwner,
    StampChunk,
    ResetStamp,
    SocSign,
    FeedOwner,
    MigrateSecrets,
    CheckBatch,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TempAuthGrantInput {
    pub app_id: String,
    #[serde(default)]
    pub network_id: Option<u64>,
    pub manifest_hash: Option<String>,
    pub temp_auth_public_key_hex: String,
    pub shell_build_id: Option<String>,
    pub shell_instance_nonce: Option<String>,
    pub permissions: Vec<VaultPermission>,
    pub allowed_topics: Vec<String>,
    pub ttl_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TempAuthGrant {
    pub client_origin: String,
    pub app_id: String,
    #[serde(default)]
    pub network_id: Option<u64>,
    pub manifest_hash: Option<String>,
    pub temp_auth_public_key_hex: String,
    pub shell_build_id: Option<String>,
    pub shell_instance_nonce: Option<String>,
    pub permissions: Vec<VaultPermission>,
    pub allowed_topics: Vec<String>,
    pub wallet_address_hex: String,
    pub wallet_authorization_message: String,
    pub wallet_authorization_signature_hex: String,
    pub revoked: bool,
    pub created_at_ms: f64,
    pub expires_at_ms: f64,
    pub last_used_at_ms: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WalletTempAuthConfirmation {
    pub wallet_address_hex: String,
    pub signature_hex: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TempAuthProof {
    pub public_key_hex: String,
    pub signed_request_json: String,
    pub signature_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TempAuthSignedRequest {
    pub protocol: String,
    pub vault_origin: String,
    pub client_origin: String,
    pub request_id: String,
    pub op: String,
    pub app_id: String,
    #[serde(default)]
    pub network_id: Option<u64>,
    pub manifest_hash: Option<String>,
    pub payload_hash_hex: String,
    pub issued_at_ms: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BatchPurchasePrepared {
    pub network_id: u64,
    pub batch_owner_address_hex: String,
    pub has_existing_batch_owner: bool,
    pub depth: u8,
    pub validity_days: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BatchPurchaseCommitted {
    pub network_id: u64,
    pub batch_id_hex: String,
    pub batch_bucket_limit: u32,
    pub batch_valid_until_ms: Option<f64>,
    pub public_state: PublicBatchState,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PostageStampResult {
    pub network_id: u64,
    pub bucket_full: bool,
    pub stamp_hex: Option<String>,
    pub batch_id_hex: String,
    pub chunk_address_hex: String,
    pub bucket: u32,
    pub index: u32,
    pub timestamp_ns: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FeedUpdateSocWithStampResult {
    pub network_id: u64,
    pub soc_chunk_hex: String,
    pub soc_address_hex: String,
    pub feed_owner_address_hex: String,
    pub topic_hex: String,
    pub feed_index: u64,
    pub id_hex: String,
    pub wrapped_address_hex: String,
    pub stamp_hex: Option<String>,
    pub bucket_full: bool,
    pub bucket: u32,
    pub stamp_index: u32,
    pub batch_id_hex: String,
    pub timestamp_ns: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum VaultRequest {
    Ping {
        request_id: String,
    },
    AuthorizeTempAuth {
        request_id: String,
        grant: TempAuthGrantInput,
    },
    RevokeTempAuth {
        request_id: String,
        public_key_hex: String,
    },
    GetBatchState {
        request_id: String,
    },
    CheckBatchState {
        request_id: String,
        app_id: String,
        #[serde(default)]
        network_id: Option<u64>,
        manifest_hash: Option<String>,
        auth: TempAuthProof,
    },
    PrepareBatchPurchase {
        request_id: String,
        app_id: String,
        #[serde(default)]
        network_id: Option<u64>,
        manifest_hash: Option<String>,
        auth: TempAuthProof,
        depth: u8,
        validity_days: u64,
    },
    CommitBatchPurchase {
        request_id: String,
        app_id: String,
        #[serde(default)]
        network_id: Option<u64>,
        manifest_hash: Option<String>,
        auth: TempAuthProof,
        batch_id_hex: String,
        batch_bucket_limit: u32,
        batch_depth: Option<u8>,
        batch_valid_until_ms: Option<f64>,
    },
    EnsureFeedOwner {
        request_id: String,
        app_id: String,
        #[serde(default)]
        network_id: Option<u64>,
        manifest_hash: Option<String>,
        auth: TempAuthProof,
    },
    LoadFeedOwner {
        request_id: String,
        app_id: String,
        #[serde(default)]
        network_id: Option<u64>,
        manifest_hash: Option<String>,
        auth: TempAuthProof,
    },
    StampChunk {
        request_id: String,
        app_id: String,
        #[serde(default)]
        network_id: Option<u64>,
        manifest_hash: Option<String>,
        auth: TempAuthProof,
        chunk_address_hex: String,
    },
    ResetStamp {
        request_id: String,
        app_id: String,
        #[serde(default)]
        network_id: Option<u64>,
        manifest_hash: Option<String>,
        auth: TempAuthProof,
    },
    CreateFeedUpdateSocWithStamp {
        request_id: String,
        app_id: String,
        #[serde(default)]
        network_id: Option<u64>,
        manifest_hash: Option<String>,
        auth: TempAuthProof,
        topic: String,
        feed_index: u64,
        wrapped_content_b64: String,
    },
    PutMigratedSecrets {
        request_id: String,
        app_id: String,
        #[serde(default)]
        network_id: Option<u64>,
        manifest_hash: Option<String>,
        auth: TempAuthProof,
        batch_id_hex: Option<String>,
        batch_owner_key_hex: Option<String>,
        batch_bucket_limit: Option<u32>,
        feed_owner_key_hex: Option<String>,
    },
}

impl VaultRequest {
    pub fn request_id(&self) -> &str {
        match self {
            Self::Ping { request_id }
            | Self::AuthorizeTempAuth { request_id, .. }
            | Self::RevokeTempAuth { request_id, .. }
            | Self::GetBatchState { request_id }
            | Self::CheckBatchState { request_id, .. }
            | Self::PrepareBatchPurchase { request_id, .. }
            | Self::CommitBatchPurchase { request_id, .. }
            | Self::EnsureFeedOwner { request_id, .. }
            | Self::LoadFeedOwner { request_id, .. }
            | Self::StampChunk { request_id, .. }
            | Self::ResetStamp { request_id, .. }
            | Self::CreateFeedUpdateSocWithStamp { request_id, .. }
            | Self::PutMigratedSecrets { request_id, .. } => request_id,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(
    tag = "status",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum VaultResponse {
    Ok {
        request_id: String,
        result: serde_json::Value,
    },
    Denied {
        request_id: String,
        reason: String,
    },
    NotFound {
        request_id: String,
    },
    InternalError {
        request_id: String,
        message: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SessionKind {
    OfficialShell,
    Dapp,
}

#[derive(Debug, Clone)]
pub struct SessionContext {
    pub kind: SessionKind,
    pub client_origin: String,
    pub client_name: Option<String>,
    pub shell_build_id: Option<String>,
    pub shell_instance_nonce: Option<String>,
}

impl SessionContext {
    pub fn is_official_shell(&self) -> bool {
        matches!(self.kind, SessionKind::OfficialShell)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionReady {
    pub kind: String,
    pub protocol: u32,
    pub vault_origin: String,
    pub session_kind: SessionKind,
    pub shell_build_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionInit {
    pub kind: String,
    pub protocol: u32,
    pub client_name: Option<String>,
    pub session_kind: Option<SessionKind>,
    pub shell_build_id: Option<String>,
    pub shell_instance_nonce: Option<String>,
}
