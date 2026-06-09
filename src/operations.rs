use crate::database::{
    VaultStorage, decode_hex_exact, normalize_wallet_address_hex, public_address_from_private_key,
};
use crate::failures::VaultError;
use crate::schema::{
    BatchPurchaseCommitted, BatchPurchasePrepared, FeedUpdateSocWithStampResult,
    PostageStampResult, PublicBatchState, VaultSecrets,
};
use crate::swarm_chunk::{feed_update_id, make_soc_with_owner_key};
use alloy_primitives::keccak256;
use alloy_signer::Signer;
use alloy_signer_local::PrivateKeySigner;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use js_sys::Date;
use std::cell::RefCell;
use std::convert::TryInto;
use std::rc::Rc;

#[derive(Default)]
pub struct StampSignerCache {
    current: Option<Rc<CachedStampSigner>>,
}

#[derive(Clone)]
struct CachedStampSigner {
    wallet_address_hex: String,
    network_id: u64,
    batch_id: Vec<u8>,
    batch_id_hex: String,
    batch_bucket_limit: u32,
    signer: PrivateKeySigner,
}

struct StampReservation {
    network_id: u64,
    batch_id_hex: String,
    chunk_address_hex: String,
    bucket: u32,
    index: u32,
    bucket_full: bool,
}

impl StampSignerCache {
    pub fn clear(&mut self) {
        self.current = None;
    }
}

pub async fn put_migrated_secrets(
    storage: &VaultStorage,
    wallet_address_hex: &str,
    network_id: u64,
    batch_id_hex: Option<String>,
    batch_owner_key_hex: Option<String>,
    batch_bucket_limit: Option<u32>,
    feed_owner_key_hex: Option<String>,
) -> Result<serde_json::Value, VaultError> {
    let mut batch_secrets: VaultSecrets = storage
        .load_or_default_batch_secrets_for_wallet_network(wallet_address_hex, network_id)
        .await?;
    if let Some(value) = batch_id_hex {
        batch_secrets.batch_id = decode_hex_exact("batch_id_hex", &value, 32)?;
    }
    if let Some(value) = batch_owner_key_hex {
        batch_secrets.batch_owner_key = decode_hex_exact("batch_owner_key_hex", &value, 32)?;
    }
    if let Some(value) = batch_bucket_limit {
        batch_secrets.batch_bucket_limit = value;
    }
    batch_secrets.batch_last_validity_check_ms = Some(Date::now());
    storage
        .save_batch_secrets_for_wallet_network(wallet_address_hex, network_id, &batch_secrets)
        .await?;

    if let Some(value) = feed_owner_key_hex {
        let mut wallet_secrets: VaultSecrets = storage
            .load_or_default_secrets_for_wallet(wallet_address_hex)
            .await?;
        wallet_secrets.feed_owner_key = decode_hex_exact("feed_owner_key_hex", &value, 32)?;
        storage
            .save_secrets_for_wallet(wallet_address_hex, &wallet_secrets)
            .await?;
    }

    Ok(serde_json::json!({
        "migrated": true,
        "networkId": network_id,
        "publicState": storage
            .public_batch_state_for_wallet_network(wallet_address_hex, network_id)
            .await?
    }))
}

pub async fn check_batch_state(
    storage: &VaultStorage,
    wallet_address_hex: &str,
    network_id: u64,
) -> Result<serde_json::Value, VaultError> {
    let mut secrets = storage
        .load_or_default_batch_secrets_for_wallet_network(wallet_address_hex, network_id)
        .await?;
    secrets.batch_last_validity_check_ms = Some(Date::now());
    storage
        .save_batch_secrets_for_wallet_network(wallet_address_hex, network_id, &secrets)
        .await?;
    let state: PublicBatchState = storage
        .public_batch_state_for_wallet_network(wallet_address_hex, network_id)
        .await?;
    serde_json::to_value(state)
        .map_err(|e| VaultError::internal(format!("batch state encode failed: {e:?}")))
}

pub async fn prepare_batch_purchase(
    storage: &VaultStorage,
    wallet_address_hex: &str,
    network_id: u64,
    depth: u8,
    validity_days: u64,
) -> Result<serde_json::Value, VaultError> {
    if depth < 17 {
        return Err(VaultError::internal(
            "depth should be at least 17 for a useful Swarm batch",
        ));
    }
    let before = storage
        .public_batch_state_for_wallet_network(wallet_address_hex, network_id)
        .await?;
    let key = storage
        .ensure_batch_owner_key_for_wallet_network(wallet_address_hex, network_id)
        .await?;
    let owner = public_address_from_private_key(&key)?;
    let result = BatchPurchasePrepared {
        network_id,
        batch_owner_address_hex: owner,
        has_existing_batch_owner: before.has_batch_owner,
        depth,
        validity_days,
    };
    serde_json::to_value(result)
        .map_err(|e| VaultError::internal(format!("prepare batch result encode failed: {e:?}")))
}

pub async fn commit_batch_purchase(
    storage: &VaultStorage,
    wallet_address_hex: &str,
    network_id: u64,
    batch_id_hex: String,
    batch_bucket_limit: u32,
    batch_depth: Option<u8>,
    batch_valid_until_ms: Option<f64>,
) -> Result<serde_json::Value, VaultError> {
    let mut secrets = storage
        .load_or_default_batch_secrets_for_wallet_network(wallet_address_hex, network_id)
        .await?;
    if secrets.batch_owner_key.len() != 32 {
        return Err(VaultError::denied(
            "cannot commit a batch before prepareBatchPurchase creates a vault-owned batch owner key",
        ));
    }
    secrets.batch_id = decode_hex_exact("batch_id_hex", &batch_id_hex, 32)?;
    secrets.batch_bucket_limit = batch_bucket_limit;
    secrets.batch_depth = batch_depth;
    secrets.batch_valid_until_ms = batch_valid_until_ms;
    secrets.batch_purchased_at_ms = Some(Date::now());
    secrets.batch_last_validity_check_ms = Some(Date::now());
    storage
        .save_batch_secrets_for_wallet_network(wallet_address_hex, network_id, &secrets)
        .await?;

    let result = BatchPurchaseCommitted {
        network_id,
        batch_id_hex: hex::encode(&secrets.batch_id),
        batch_bucket_limit,
        batch_valid_until_ms,
        public_state: storage
            .public_batch_state_for_wallet_network(wallet_address_hex, network_id)
            .await?,
    };
    serde_json::to_value(result)
        .map_err(|e| VaultError::internal(format!("commit batch result encode failed: {e:?}")))
}

pub async fn ensure_feed_owner(
    storage: &VaultStorage,
    wallet_address_hex: &str,
) -> Result<serde_json::Value, VaultError> {
    let key = storage
        .ensure_feed_owner_key_for_wallet(wallet_address_hex)
        .await?;
    let owner = public_address_from_private_key(&key)?;
    Ok(serde_json::json!({ "hasFeedOwner": true, "feedOwnerAddressHex": owner }))
}

pub async fn load_feed_owner(
    storage: &VaultStorage,
    wallet_address_hex: &str,
) -> Result<serde_json::Value, VaultError> {
    let secrets = storage
        .load_or_default_secrets_for_wallet(wallet_address_hex)
        .await?;
    let feed_owner_address_hex = if secrets.feed_owner_key.len() == 32 {
        Some(public_address_from_private_key(&secrets.feed_owner_key)?)
    } else {
        None
    };
    Ok(serde_json::json!({
        "hasFeedOwner": feed_owner_address_hex.is_some(),
        "feedOwnerAddressHex": feed_owner_address_hex,
    }))
}

pub async fn stamp_chunk(
    storage: &VaultStorage,
    wallet_address_hex: &str,
    network_id: u64,
    chunk_address_hex: String,
) -> Result<serde_json::Value, VaultError> {
    serde_json::to_value(
        stamp_chunk_hex(storage, wallet_address_hex, network_id, chunk_address_hex).await?,
    )
    .map_err(|e| VaultError::internal(format!("postage result encode failed: {e:?}")))
}

pub async fn stamp_chunk_with_cache(
    storage: &VaultStorage,
    cache: &RefCell<StampSignerCache>,
    wallet_address_hex: &str,
    network_id: u64,
    chunk_address_hex: String,
) -> Result<serde_json::Value, VaultError> {
    serde_json::to_value(
        stamp_chunk_hex_with_cache(
            storage,
            cache,
            wallet_address_hex,
            network_id,
            chunk_address_hex,
        )
        .await?,
    )
    .map_err(|e| VaultError::internal(format!("postage result encode failed: {e:?}")))
}

pub async fn reset_stamp(
    storage: &VaultStorage,
    wallet_address_hex: &str,
    network_id: u64,
) -> Result<serde_json::Value, VaultError> {
    let secrets = load_batch_secrets(storage, wallet_address_hex, network_id).await?;
    let batch_id_hex = hex::encode(&secrets.batch_id);
    let counters_cleared = storage
        .reset_stamp_counters_for_wallet(wallet_address_hex, network_id, &batch_id_hex)
        .await?;
    Ok(serde_json::json!({
        "reset": true,
        "networkId": network_id,
        "batchIdHex": batch_id_hex,
        "countersCleared": counters_cleared,
        "publicState": storage
            .public_batch_state_for_wallet_network(wallet_address_hex, network_id)
            .await?
    }))
}

pub async fn stamp_chunk_from_database(
    storage: &VaultStorage,
    wallet_address_hex: &str,
    network_id: u64,
    chunk_address: Vec<u8>,
) -> Result<PostageStampResult, VaultError> {
    if chunk_address.len() != 32 {
        return Err(VaultError::internal(format!(
            "chunk_address must be 32 bytes, got {}",
            chunk_address.len()
        )));
    }
    stamp_chunk_hex(
        storage,
        wallet_address_hex,
        network_id,
        hex::encode(chunk_address),
    )
    .await
}

pub async fn stamp_chunk_from_database_cached(
    storage: &VaultStorage,
    cache: &RefCell<StampSignerCache>,
    wallet_address_hex: &str,
    network_id: u64,
    chunk_address: Vec<u8>,
) -> Result<PostageStampResult, VaultError> {
    if chunk_address.len() != 32 {
        return Err(VaultError::internal(format!(
            "chunk_address must be 32 bytes, got {}",
            chunk_address.len()
        )));
    }
    stamp_chunk_hex_with_cache(
        storage,
        cache,
        wallet_address_hex,
        network_id,
        hex::encode(chunk_address),
    )
    .await
}

async fn stamp_chunk_hex(
    storage: &VaultStorage,
    wallet_address_hex: &str,
    network_id: u64,
    chunk_address_hex: String,
) -> Result<PostageStampResult, VaultError> {
    let chunk_address = decode_hex_exact("chunk_address_hex", &chunk_address_hex, 32)?;
    let secrets = load_batch_secrets(storage, wallet_address_hex, network_id).await?;
    let signer = PrivateKeySigner::from_slice(&secrets.batch_owner_key)
        .map_err(|e| VaultError::internal(format!("invalid batch owner key: {e:?}")))?;
    let batch = CachedStampSigner {
        wallet_address_hex: normalize_wallet_address_hex(wallet_address_hex)?,
        network_id,
        batch_id_hex: hex::encode(&secrets.batch_id),
        batch_id: secrets.batch_id,
        batch_bucket_limit: secrets.batch_bucket_limit,
        signer,
    };
    sign_stamp(storage, wallet_address_hex, &batch, chunk_address).await
}

async fn stamp_chunk_hex_with_cache(
    storage: &VaultStorage,
    cache: &RefCell<StampSignerCache>,
    wallet_address_hex: &str,
    network_id: u64,
    chunk_address_hex: String,
) -> Result<PostageStampResult, VaultError> {
    let chunk_address = decode_hex_exact("chunk_address_hex", &chunk_address_hex, 32)?;
    let batch = load_cached_stamp_signer(storage, cache, wallet_address_hex, network_id).await?;
    sign_stamp(storage, wallet_address_hex, batch.as_ref(), chunk_address).await
}

async fn sign_stamp(
    storage: &VaultStorage,
    wallet_address_hex: &str,
    batch: &CachedStampSigner,
    chunk_address: Vec<u8>,
) -> Result<PostageStampResult, VaultError> {
    let reservation =
        reserve_stamp_index(storage, wallet_address_hex, batch, &chunk_address).await?;
    if reservation.bucket_full {
        return Ok(PostageStampResult {
            network_id: reservation.network_id,
            bucket_full: true,
            stamp_hex: None,
            batch_id_hex: reservation.batch_id_hex,
            chunk_address_hex: reservation.chunk_address_hex,
            bucket: reservation.bucket,
            index: reservation.index,
            timestamp_ns: "0".to_string(),
        });
    }

    let index_bytes = [
        reservation.bucket.to_be_bytes(),
        reservation.index.to_be_bytes(),
    ]
    .concat();
    let timestamp: u64 = (Date::now() as u64) * 1_000_000;
    let timestamp_bytes = timestamp.to_be_bytes().to_vec();
    let digest = keccak256(
        [
            chunk_address.clone(),
            batch.batch_id.clone(),
            index_bytes.clone(),
            timestamp_bytes.clone(),
        ]
        .concat(),
    );

    let signature = batch
        .signer
        .sign_message(digest.as_slice())
        .await
        .map_err(|e| VaultError::internal(format!("postage stamp signing failed: {e:?}")))?
        .as_bytes()
        .to_vec();
    if signature.len() != 65 {
        return Err(VaultError::internal(format!(
            "postage signature should be 65 bytes, got {}",
            signature.len()
        )));
    }

    let stamp = [
        batch.batch_id.clone(),
        index_bytes,
        timestamp_bytes,
        signature,
    ]
    .concat();
    Ok(PostageStampResult {
        network_id: reservation.network_id,
        bucket_full: false,
        stamp_hex: Some(hex::encode(stamp)),
        batch_id_hex: reservation.batch_id_hex,
        chunk_address_hex: hex::encode(chunk_address),
        bucket: reservation.bucket,
        index: reservation.index,
        timestamp_ns: timestamp.to_string(),
    })
}

async fn load_cached_stamp_signer(
    storage: &VaultStorage,
    cache: &RefCell<StampSignerCache>,
    wallet_address_hex: &str,
    network_id: u64,
) -> Result<Rc<CachedStampSigner>, VaultError> {
    let wallet = normalize_wallet_address_hex(wallet_address_hex)?;
    if let Some(current) = cache.borrow().current.as_ref()
        && current.wallet_address_hex == wallet
        && current.network_id == network_id
    {
        return Ok(current.clone());
    }

    let secrets = load_batch_secrets(storage, &wallet, network_id).await?;
    let signer = PrivateKeySigner::from_slice(&secrets.batch_owner_key)
        .map_err(|e| VaultError::internal(format!("invalid batch owner key: {e:?}")))?;
    let current = Rc::new(CachedStampSigner {
        wallet_address_hex: wallet,
        network_id,
        batch_id_hex: hex::encode(&secrets.batch_id),
        batch_id: secrets.batch_id,
        batch_bucket_limit: secrets.batch_bucket_limit,
        signer,
    });
    cache.borrow_mut().current = Some(current.clone());
    Ok(current)
}

pub async fn create_feed_update_soc_with_stamp(
    storage: &VaultStorage,
    wallet_address_hex: &str,
    network_id: u64,
    topic: String,
    feed_index: u64,
    wrapped_content_b64: String,
) -> Result<serde_json::Value, VaultError> {
    let wrapped_content = decode_b64("wrapped_content_b64", &wrapped_content_b64)?;
    serde_json::to_value(
        create_feed_update_soc_with_stamp_from_database(
            storage,
            wallet_address_hex,
            network_id,
            topic,
            feed_index,
            wrapped_content,
        )
        .await?,
    )
    .map_err(|e| VaultError::internal(format!("feed SOC-with-stamp result encode failed: {e:?}")))
}

pub async fn create_feed_update_soc_with_stamp_from_database(
    storage: &VaultStorage,
    wallet_address_hex: &str,
    network_id: u64,
    topic: String,
    feed_index: u64,
    wrapped_content: Vec<u8>,
) -> Result<FeedUpdateSocWithStampResult, VaultError> {
    let (id_bytes, topic_hex) = feed_update_id(&topic, feed_index)?;
    let feed_owner_key = storage
        .ensure_feed_owner_key_for_wallet(wallet_address_hex)
        .await?;
    let soc = make_soc_with_owner_key(&wrapped_content, &feed_owner_key, &id_bytes).await?;
    let stamp = stamp_chunk_hex(
        storage,
        wallet_address_hex,
        network_id,
        hex::encode(&soc.soc_address),
    )
    .await?;

    Ok(FeedUpdateSocWithStampResult {
        network_id,
        soc_chunk_hex: hex::encode(soc.soc_chunk),
        soc_address_hex: hex::encode(soc.soc_address),
        feed_owner_address_hex: hex::encode(soc.owner_address),
        topic_hex,
        feed_index,
        id_hex: hex::encode(soc.id_bytes),
        wrapped_address_hex: hex::encode(soc.wrapped_address),
        stamp_hex: stamp.stamp_hex,
        bucket_full: stamp.bucket_full,
        bucket: stamp.bucket,
        stamp_index: stamp.index,
        batch_id_hex: stamp.batch_id_hex,
        timestamp_ns: stamp.timestamp_ns,
    })
}

fn decode_b64(label: &str, value: &str) -> Result<Vec<u8>, VaultError> {
    B64.decode(value.as_bytes())
        .map_err(|e| VaultError::internal(format!("invalid {label}: {e:?}")))
}

async fn load_batch_secrets(
    storage: &VaultStorage,
    wallet_address_hex: &str,
    network_id: u64,
) -> Result<VaultSecrets, VaultError> {
    let secrets = storage
        .load_or_default_batch_secrets_for_wallet_network(wallet_address_hex, network_id)
        .await?;
    if secrets.batch_owner_key.len() != 32 {
        return Err(VaultError::denied(
            "vault has no batch owner key; call prepareBatchPurchase or migrate a batch first",
        ));
    }
    if secrets.batch_id.len() != 32 {
        return Err(VaultError::denied(
            "vault has no batch id; commit the purchased batch first",
        ));
    }
    if secrets.batch_bucket_limit == 0 {
        return Err(VaultError::denied(
            "vault batch bucket limit is zero; commit or migrate a valid batch first",
        ));
    }
    Ok(secrets)
}

async fn reserve_stamp_index(
    storage: &VaultStorage,
    wallet_address_hex: &str,
    batch: &CachedStampSigner,
    chunk_address: &[u8],
) -> Result<StampReservation, VaultError> {
    let bucket = bucket_from_chunk_address(chunk_address)?;
    let (index, bucket_full) = storage
        .reserve_bucket_for_wallet(
            wallet_address_hex,
            batch.network_id,
            &batch.batch_id_hex,
            bucket,
            batch.batch_bucket_limit,
        )
        .await?;
    Ok(StampReservation {
        network_id: batch.network_id,
        bucket_full,
        batch_id_hex: batch.batch_id_hex.clone(),
        chunk_address_hex: hex::encode(chunk_address),
        bucket,
        index,
    })
}

fn bucket_from_chunk_address(chunk_address: &[u8]) -> Result<u32, VaultError> {
    if chunk_address.len() != 32 {
        return Err(VaultError::internal(format!(
            "chunk address must be 32 bytes, got {}",
            chunk_address.len()
        )));
    }
    let first_four: [u8; 4] = chunk_address[..4]
        .try_into()
        .map_err(|_| VaultError::internal("chunk address shorter than four bytes"))?;
    Ok(u32::from_be_bytes(first_four) >> (32 - 16))
}
