use weeb3_secure_vault::{VaultStorage, operations};

pub async fn stamp_chunk_inside_vault(
    vault_storage: &VaultStorage,
    wallet_address_hex: &str,
    network_id: u64,
    chunk_address: Vec<u8>,
) -> Result<(Vec<u8>, bool), String> {
    let signed = operations::stamp_chunk_from_database(
        vault_storage,
        wallet_address_hex,
        network_id,
        chunk_address,
    )
    .await
    .map_err(|e| e.to_string())?;

    if signed.bucket_full {
        return Ok((vec![], true));
    }

    let stamp_hex = signed.stamp_hex.unwrap_or_default();
    let stamp = hex::decode(stamp_hex).map_err(|e| format!("bad stamp hex: {e:?}"))?;
    Ok((stamp, false))
}

pub async fn feed_soc_with_stamp_inside_vault(
    vault_storage: &VaultStorage,
    wallet_address_hex: &str,
    network_id: u64,
    topic: String,
    index_up: u64,
    soc_wrapped_content: Vec<u8>,
) -> Result<(), String> {
    let signed = operations::create_feed_update_soc_with_stamp_from_database(
        vault_storage,
        wallet_address_hex,
        network_id,
        topic,
        index_up,
        soc_wrapped_content,
    )
    .await
    .map_err(|e| e.to_string())?;

    if signed.bucket_full {
        return Err("bucket full".to_string());
    }

    let _soc_chunk = hex::decode(signed.soc_chunk_hex).map_err(|e| format!("bad soc: {e:?}"))?;
    let _stamp = hex::decode(signed.stamp_hex.unwrap_or_default())
        .map_err(|e| format!("bad stamp: {e:?}"))?;
    Ok(())
}
