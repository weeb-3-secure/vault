use crate::failures::{VaultError, js_err};
use crate::schema::{
    BatchValidityStatus, DEFAULT_DB_NAME, PublicBatchState, STORE_COUNTERS, STORE_SECRETS,
    STORE_TEMP_AUTH_GRANTS, VaultSecrets,
};
use alloy_signer_local::PrivateKeySigner;
use indexed_db_futures::database::Database;
use indexed_db_futures::prelude::*;
use indexed_db_futures::transaction::TransactionMode;
use js_sys::Date;
use serde::{Serialize, de::DeserializeOwned};
use zeroize::Zeroize;

pub struct VaultStorage {
    db: Database,
}

impl VaultStorage {
    pub async fn open() -> Result<Self, VaultError> {
        let db = Database::open(DEFAULT_DB_NAME.to_string())
            .with_version(2u8)
            .with_on_upgrade_needed(|_event, db| {
                let _ = db.create_object_store(STORE_SECRETS).build();
                let _ = db.create_object_store(STORE_TEMP_AUTH_GRANTS).build();
                let _ = db.create_object_store(STORE_COUNTERS).build();
                Ok(())
            })
            .await
            .map_err(js_err)?;
        Ok(Self { db })
    }

    pub async fn get_json<T>(&self, store_name: &str, key: &str) -> Result<Option<T>, VaultError>
    where
        T: DeserializeOwned,
    {
        let tx = self
            .db
            .transaction(store_name)
            .with_mode(TransactionMode::Readonly)
            .build()
            .map_err(js_err)?;
        let store = tx.object_store(store_name).map_err(js_err)?;
        let req = store.get(key.to_string()).serde().map_err(js_err)?;
        let result: Option<T> = req.await.map_err(js_err)?;
        let _ = tx.commit().await;
        Ok(result)
    }

    pub async fn set_json<T>(
        &self,
        store_name: &str,
        key: &str,
        value: &T,
    ) -> Result<(), VaultError>
    where
        T: Serialize,
    {
        let tx = self
            .db
            .transaction(store_name)
            .with_mode(TransactionMode::Readwrite)
            .build()
            .map_err(js_err)?;
        let store = tx.object_store(store_name).map_err(js_err)?;
        store
            .put(value)
            .with_key(key.to_string())
            .serde()
            .map_err(js_err)?;
        tx.commit().await.map_err(js_err)?;
        Ok(())
    }

    pub async fn load_secrets_for_wallet(
        &self,
        wallet_address_hex: &str,
    ) -> Result<Option<VaultSecrets>, VaultError> {
        let key = wallet_secrets_key(wallet_address_hex)?;
        self.get_json(STORE_SECRETS, &key).await
    }

    pub async fn save_secrets_for_wallet(
        &self,
        wallet_address_hex: &str,
        secrets: &VaultSecrets,
    ) -> Result<(), VaultError> {
        let key = wallet_secrets_key(wallet_address_hex)?;
        self.set_json(STORE_SECRETS, &key, secrets).await
    }

    pub async fn load_or_default_secrets_for_wallet(
        &self,
        wallet_address_hex: &str,
    ) -> Result<VaultSecrets, VaultError> {
        Ok(self
            .load_secrets_for_wallet(wallet_address_hex)
            .await?
            .unwrap_or_default())
    }

    pub async fn load_batch_secrets_for_wallet_network(
        &self,
        wallet_address_hex: &str,
        network_id: u64,
    ) -> Result<Option<VaultSecrets>, VaultError> {
        let key = wallet_network_batch_secrets_key(wallet_address_hex, network_id)?;
        self.get_json(STORE_SECRETS, &key).await
    }

    pub async fn save_batch_secrets_for_wallet_network(
        &self,
        wallet_address_hex: &str,
        network_id: u64,
        secrets: &VaultSecrets,
    ) -> Result<(), VaultError> {
        let key = wallet_network_batch_secrets_key(wallet_address_hex, network_id)?;
        self.set_json(STORE_SECRETS, &key, secrets).await
    }

    pub async fn load_or_default_batch_secrets_for_wallet_network(
        &self,
        wallet_address_hex: &str,
        network_id: u64,
    ) -> Result<VaultSecrets, VaultError> {
        Ok(self
            .load_batch_secrets_for_wallet_network(wallet_address_hex, network_id)
            .await?
            .unwrap_or_default())
    }

    pub async fn reserve_bucket_for_wallet(
        &self,
        wallet_address_hex: &str,
        network_id: u64,
        batch_id_hex: &str,
        bucket: u32,
        bucket_limit: u32,
    ) -> Result<(u32, bool), VaultError> {
        let wallet = normalize_wallet_address_hex(wallet_address_hex)?;
        let network = normalize_network_id(network_id)?;
        let cleaned = batch_id_hex.strip_prefix("0x").unwrap_or(batch_id_hex);
        let key = format!("stamp:{wallet}:network:{network}:{cleaned}:{bucket}");
        let tx = self
            .db
            .transaction(STORE_COUNTERS)
            .with_mode(TransactionMode::Readwrite)
            .build()
            .map_err(js_err)?;
        let store = tx.object_store(STORE_COUNTERS).map_err(js_err)?;
        let current_req = store.get(key.clone()).serde().map_err(js_err)?;
        let current: Option<u32> = current_req.await.map_err(js_err)?;
        let index = current.unwrap_or(0);
        if index >= bucket_limit {
            tx.commit().await.map_err(js_err)?;
            return Ok((index, true));
        }
        let next = index.saturating_add(1);
        store.put(&next).with_key(key).serde().map_err(js_err)?;
        tx.commit().await.map_err(js_err)?;
        Ok((index, false))
    }

    pub async fn reset_stamp_counters_for_wallet(
        &self,
        wallet_address_hex: &str,
        network_id: u64,
        batch_id_hex: &str,
    ) -> Result<u32, VaultError> {
        let prefix = stamp_counter_prefix(wallet_address_hex, network_id, batch_id_hex)?;
        let upper = format!("{prefix}~");
        let tx = self
            .db
            .transaction(STORE_COUNTERS)
            .with_mode(TransactionMode::Readwrite)
            .build()
            .map_err(js_err)?;
        let store = tx.object_store(STORE_COUNTERS).map_err(js_err)?;
        let deleted = store
            .count()
            .with_query(prefix.clone()..upper.clone())
            .serde()
            .map_err(js_err)?
            .await
            .map_err(js_err)?;
        store
            .delete(prefix..upper)
            .serde()
            .map_err(js_err)?
            .await
            .map_err(js_err)?;
        tx.commit().await.map_err(js_err)?;
        Ok(deleted)
    }

    pub async fn ensure_batch_owner_key_for_wallet_network(
        &self,
        wallet_address_hex: &str,
        network_id: u64,
    ) -> Result<Vec<u8>, VaultError> {
        let mut secrets = self
            .load_or_default_batch_secrets_for_wallet_network(wallet_address_hex, network_id)
            .await?;
        if secrets.batch_owner_key.len() != 32 {
            let mut key = random_32()?;
            secrets.batch_owner_key = key.clone();
            self.save_batch_secrets_for_wallet_network(wallet_address_hex, network_id, &secrets)
                .await?;
            key.zeroize();
        }
        Ok(secrets.batch_owner_key)
    }

    pub async fn ensure_feed_owner_key_for_wallet(
        &self,
        wallet_address_hex: &str,
    ) -> Result<Vec<u8>, VaultError> {
        let mut secrets = self
            .load_or_default_secrets_for_wallet(wallet_address_hex)
            .await?;
        if secrets.feed_owner_key.len() != 32 {
            let mut key = random_32()?;
            secrets.feed_owner_key = key.clone();
            self.save_secrets_for_wallet(wallet_address_hex, &secrets)
                .await?;
            key.zeroize();
        }
        Ok(secrets.feed_owner_key)
    }

    pub async fn public_batch_state_for_wallet_network(
        &self,
        wallet_address_hex: &str,
        network_id: u64,
    ) -> Result<PublicBatchState, VaultError> {
        let wallet_address_hex = normalize_wallet_address_hex(wallet_address_hex)?;
        let network_id = normalize_network_id(network_id)?;
        let secrets = self
            .load_or_default_batch_secrets_for_wallet_network(&wallet_address_hex, network_id)
            .await?;
        let wallet_secrets = self
            .load_or_default_secrets_for_wallet(&wallet_address_hex)
            .await?;
        let has_batch_owner = secrets.batch_owner_key.len() == 32;
        let has_batch = has_batch_owner && secrets.batch_id.len() == 32;
        let now = Date::now();
        let batch_owner_address_hex = if has_batch_owner {
            Some(public_address_from_private_key(&secrets.batch_owner_key)?)
        } else {
            None
        };
        let feed_owner_address_hex = if wallet_secrets.feed_owner_key.len() == 32 {
            Some(public_address_from_private_key(
                &wallet_secrets.feed_owner_key,
            )?)
        } else {
            None
        };
        let batch_validity_status = if !has_batch {
            BatchValidityStatus::Missing
        } else if let Some(until) = secrets.batch_valid_until_ms {
            if until > now {
                BatchValidityStatus::Usable
            } else {
                BatchValidityStatus::Expired
            }
        } else {
            BatchValidityStatus::Unknown
        };
        Ok(PublicBatchState {
            wallet_address_hex: Some(wallet_address_hex),
            network_id,
            has_batch_owner,
            has_batch,
            batch_id_hex: if secrets.batch_id.is_empty() {
                None
            } else {
                Some(hex::encode(&secrets.batch_id))
            },
            batch_owner_address_hex,
            batch_bucket_limit: secrets.batch_bucket_limit,
            batch_depth: secrets.batch_depth,
            batch_valid_until_ms: secrets.batch_valid_until_ms,
            batch_last_validity_check_ms: secrets.batch_last_validity_check_ms,
            batch_validity_status,
            has_feed_owner: wallet_secrets.feed_owner_key.len() == 32,
            feed_owner_address_hex,
        })
    }
}

fn stamp_counter_prefix(
    wallet_address_hex: &str,
    network_id: u64,
    batch_id_hex: &str,
) -> Result<String, VaultError> {
    let wallet = normalize_wallet_address_hex(wallet_address_hex)?;
    let network = normalize_network_id(network_id)?;
    let cleaned = batch_id_hex.strip_prefix("0x").unwrap_or(batch_id_hex);
    let decoded = hex::decode(cleaned)
        .map_err(|e| VaultError::internal(format!("invalid batch id hex: {e:?}")))?;
    if decoded.len() != 32 {
        return Err(VaultError::internal(format!(
            "batch id must be 32 bytes, got {}",
            decoded.len()
        )));
    }
    Ok(format!("stamp:{wallet}:network:{network}:{cleaned}:"))
}

pub fn random_32() -> Result<Vec<u8>, VaultError> {
    let mut key = vec![0u8; 32];
    getrandom::fill(&mut key).map_err(|e| VaultError::internal(format!("random failed: {e:?}")))?;
    Ok(key)
}

pub fn normalize_wallet_address_hex(value: &str) -> Result<String, VaultError> {
    let cleaned = value
        .strip_prefix("0x")
        .unwrap_or(value)
        .to_ascii_lowercase();
    let decoded = hex::decode(&cleaned)
        .map_err(|e| VaultError::denied(format!("invalid wallet address hex: {e:?}")))?;
    if decoded.len() != 20 {
        return Err(VaultError::denied(format!(
            "wallet address must be 20 bytes, got {}",
            decoded.len()
        )));
    }
    Ok(hex::encode(decoded))
}

pub fn normalize_network_id(value: u64) -> Result<u64, VaultError> {
    if value == 0 {
        return Err(VaultError::denied("networkId must be nonzero"));
    }
    Ok(value)
}

pub fn wallet_secrets_key(wallet_address_hex: &str) -> Result<String, VaultError> {
    Ok(format!(
        "wallet:{}",
        normalize_wallet_address_hex(wallet_address_hex)?
    ))
}

pub fn wallet_network_batch_secrets_key(
    wallet_address_hex: &str,
    network_id: u64,
) -> Result<String, VaultError> {
    Ok(format!(
        "wallet:{}:network:{}",
        normalize_wallet_address_hex(wallet_address_hex)?,
        normalize_network_id(network_id)?
    ))
}

pub fn public_address_from_private_key(key: &[u8]) -> Result<String, VaultError> {
    let signer: PrivateKeySigner = PrivateKeySigner::from_slice(key)
        .map_err(|e| VaultError::internal(format!("invalid private key: {e:?}")))?;
    Ok(hex::encode(signer.address()))
}

pub fn decode_hex_exact(
    label: &str,
    value: &str,
    expected_len: usize,
) -> Result<Vec<u8>, VaultError> {
    let cleaned = value.strip_prefix("0x").unwrap_or(value);
    let decoded = hex::decode(cleaned)
        .map_err(|e| VaultError::internal(format!("invalid hex for {label}: {e:?}")))?;
    if decoded.len() != expected_len {
        return Err(VaultError::internal(format!(
            "{label} must decode to {expected_len} bytes, got {}",
            decoded.len()
        )));
    }
    Ok(decoded)
}
