use crate::database::VaultStorage;
use crate::failures::VaultError;
use crate::{operations, swarm_chunk};
use alloy_primitives::{Signature, keccak256};
use futures_util::future::join_all;
use serde_json::{Value, json};
use std::cell::RefCell;
use wasm_bindgen::prelude::*;

#[wasm_bindgen(js_name = runWeeb3SecureVaultFunctionTest)]
pub async fn run_weeb3_secure_vault_function_test() -> Result<JsValue, JsValue> {
    let report = run_function_test_report()
        .await
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    serde_wasm_bindgen::to_value(&report)
        .map_err(|e| JsValue::from_str(&format!("function test report encode failed: {e:?}")))
}

pub async fn run_function_test_report() -> Result<Value, VaultError> {
    let storage = VaultStorage::open().await?;
    let wallet_address_hex = random_hex(20)?;
    let batch_id_hex = random_hex(32)?;
    let chunk_address = random_chunk_address()?;

    operations::prepare_batch_purchase(&storage, &wallet_address_hex, 17, 1).await?;
    operations::commit_batch_purchase(
        &storage,
        &wallet_address_hex,
        batch_id_hex.clone(),
        64,
        Some(17),
        None,
    )
    .await?;

    let first_stamp =
        operations::stamp_chunk_from_database(&storage, &wallet_address_hex, chunk_address.clone())
            .await?;
    let second_stamp =
        operations::stamp_chunk_from_database(&storage, &wallet_address_hex, chunk_address.clone())
            .await?;
    if first_stamp.index != 0 || second_stamp.index != 1 {
        return Err(VaultError::internal(format!(
            "unexpected stamp indexes before reset: {}, {}",
            first_stamp.index, second_stamp.index
        )));
    }

    let reset = operations::reset_stamp(&storage, &wallet_address_hex).await?;
    let third_stamp =
        operations::stamp_chunk_from_database(&storage, &wallet_address_hex, chunk_address.clone())
            .await?;
    if third_stamp.index != 0 {
        return Err(VaultError::internal(format!(
            "unexpected stamp index after reset: {}",
            third_stamp.index
        )));
    }

    let cache = RefCell::new(operations::StampSignerCache::default());
    let concurrent_stamps = join_all((0..16).map(|_| {
        operations::stamp_chunk_from_database_cached(
            &storage,
            &cache,
            &wallet_address_hex,
            chunk_address.clone(),
        )
    }))
    .await;
    let mut concurrent_indexes = Vec::new();
    for stamp in concurrent_stamps {
        let stamp = stamp?;
        if stamp.bucket_full {
            return Err(VaultError::internal(
                "concurrent cached stamp unexpectedly returned bucket full",
            ));
        }
        concurrent_indexes.push(stamp.index);
    }
    concurrent_indexes.sort_unstable();
    let expected_indexes = (1..=16).collect::<Vec<u32>>();
    if concurrent_indexes != expected_indexes {
        return Err(VaultError::internal(format!(
            "unexpected concurrent stamp indexes: {:?}",
            concurrent_indexes
        )));
    }

    let wrapped_content = [40u64.to_le_bytes().to_vec(), vec![7u8; 40]].concat();
    let feed_update = operations::create_feed_update_soc_with_stamp_from_database(
        &storage,
        &wallet_address_hex,
        "weeb-3-secure-function-test".to_string(),
        0,
        wrapped_content,
    )
    .await?;
    let soc_chunk = hex::decode(&feed_update.soc_chunk_hex)
        .map_err(|e| VaultError::internal(format!("bad test soc chunk hex: {e:?}")))?;
    let soc_address = hex::decode(&feed_update.soc_address_hex)
        .map_err(|e| VaultError::internal(format!("bad test soc address hex: {e:?}")))?;
    let soc_valid_by_weeb3_rule = valid_soc_by_weeb3_rule(&soc_chunk, &soc_address)?;
    if !soc_valid_by_weeb3_rule {
        return Err(VaultError::internal(
            "SOC signed by vault did not satisfy weeb-3 valid_soc rule",
        ));
    }

    Ok(json!({
        "ok": true,
        "walletAddressHex": wallet_address_hex,
        "batchIdHex": batch_id_hex,
        "stampReset": {
            "firstIndex": first_stamp.index,
            "secondIndex": second_stamp.index,
            "reset": reset,
            "postResetIndex": third_stamp.index,
            "concurrentCachedIndexes": concurrent_indexes
        },
        "soc": {
            "validByWeeb3Rule": soc_valid_by_weeb3_rule,
            "socAddressHex": feed_update.soc_address_hex,
            "feedOwnerAddressHex": feed_update.feed_owner_address_hex,
            "topicHex": feed_update.topic_hex,
            "feedIndex": feed_update.feed_index
        }
    }))
}

fn valid_soc_by_weeb3_rule(chunk_content: &[u8], address: &[u8]) -> Result<bool, VaultError> {
    if chunk_content.len() < 137 || address.len() != 32 {
        return Ok(false);
    }
    let id_bytes = chunk_content[0..32].to_vec();
    let signature_bytes = chunk_content[32..97].to_vec();
    let wrapped_address = swarm_chunk::content_address(&chunk_content[97..])?;
    let to_sign = keccak256([id_bytes.clone(), wrapped_address].concat()).to_vec();
    let signature = Signature::from_raw(&signature_bytes)
        .map_err(|e| VaultError::internal(format!("bad SOC signature: {e:?}")))?;
    let owner = signature
        .recover_address_from_msg(to_sign.as_slice())
        .map_err(|e| VaultError::internal(format!("SOC owner recovery failed: {e:?}")))?;
    let address_constructed = keccak256([id_bytes, owner.to_vec()].concat()).to_vec();
    Ok(address == address_constructed.as_slice())
}

fn random_chunk_address() -> Result<Vec<u8>, VaultError> {
    let mut chunk_address =
        hex::decode("0001000000000000000000000000000000000000000000000000000000000000")
            .map_err(|e| VaultError::internal(format!("bad test chunk address: {e:?}")))?;
    let random_tail = random_hex(16)?;
    let random_tail = hex::decode(random_tail)
        .map_err(|e| VaultError::internal(format!("bad random tail: {e:?}")))?;
    chunk_address[16..32].copy_from_slice(&random_tail);
    Ok(chunk_address)
}

fn random_hex(len: usize) -> Result<String, VaultError> {
    let mut value = vec![0u8; len];
    getrandom::fill(&mut value)
        .map_err(|e| VaultError::internal(format!("random failed: {e:?}")))?;
    Ok(hex::encode(value))
}
