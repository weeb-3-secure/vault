//! Transitional Rust/WASM helpers for current weeb-3 call sites.
//!
//! The imported JS functions are narrow exports from an official shell module.
//! In this repo, `tempauth_full_flow.js` shows that module shape: it imports
//! `Weeb3SecureVaultClient`, gets an origin-specific wallet authorization,
//! keeps the client private, and exposes only upload and feed operations needed
//! by weeb-3. Do not attach these capabilities to `window` or a dApp bridge.

use js_sys::{Reflect, Uint8Array};
use wasm_bindgen::prelude::*;

#[wasm_bindgen(module = "./tempauth_full_flow.js")]
extern "C" {
    #[wasm_bindgen(catch, js_name = secureStampChunk)]
    async fn js_secure_stamp_chunk(chunk_address_hex: String) -> Result<JsValue, JsValue>;

    #[wasm_bindgen(catch, js_name = secureEnsureFeedOwner)]
    async fn js_secure_ensure_feed_owner() -> Result<JsValue, JsValue>;

    #[wasm_bindgen(catch, js_name = secureCreateFeedUpdateSocWithStamp)]
    async fn js_secure_create_feed_update_soc_with_stamp(
        topic: String,
        feed_index: f64,
        wrapped_content: Uint8Array,
    ) -> Result<JsValue, JsValue>;
}

pub struct SecureFeedUpdate {
    pub soc_actual: Vec<u8>,
    pub soc_address: Vec<u8>,
    pub stamp: Vec<u8>,
    pub bucket_full: bool,
    pub feed_owner_hex: String,
}

pub async fn stamp_chunk_with_secure_vault(chunk_address: Vec<u8>) -> (Vec<u8>, bool) {
    let Ok(result) = js_secure_stamp_chunk(hex::encode(chunk_address)).await else {
        return (vec![], false);
    };
    let bucket_full = bool_field(&result, "bucketFull").unwrap_or(false);
    if bucket_full {
        return (vec![], true);
    }
    let stamp_hex = string_field(&result, "stampHex").unwrap_or_default();
    let stamp = hex::decode(stamp_hex).unwrap_or_default();
    (stamp, false)
}

pub async fn ensure_feed_owner_with_secure_vault() -> Result<String, String> {
    let result = js_secure_ensure_feed_owner()
        .await
        .map_err(|e| format!("ensureFeedOwner failed: {e:?}"))?;
    string_field(&result, "feedOwnerAddressHex")
}

pub async fn create_feed_update_soc_with_secure_vault(
    topic: String,
    index_up: u64,
    soc_wrapped_content: Vec<u8>,
) -> Result<SecureFeedUpdate, String> {
    let wrapped = Uint8Array::from(soc_wrapped_content.as_slice());
    let result = js_secure_create_feed_update_soc_with_stamp(topic, index_up as f64, wrapped)
        .await
        .map_err(|e| format!("createFeedUpdateSocWithStamp failed: {e:?}"))?;

    let bucket_full = bool_field(&result, "bucketFull")?;
    if bucket_full {
        return Ok(SecureFeedUpdate {
            soc_actual: vec![],
            soc_address: vec![],
            stamp: vec![],
            bucket_full: true,
            feed_owner_hex: string_field(&result, "feedOwnerAddressHex").unwrap_or_default(),
        });
    }

    Ok(SecureFeedUpdate {
        soc_actual: hex::decode(string_field(&result, "socChunkHex")?)
            .map_err(|e| format!("bad socChunkHex: {e:?}"))?,
        soc_address: hex::decode(string_field(&result, "socAddressHex")?)
            .map_err(|e| format!("bad socAddressHex: {e:?}"))?,
        stamp: hex::decode(string_field(&result, "stampHex")?)
            .map_err(|e| format!("bad stampHex: {e:?}"))?,
        bucket_full: false,
        feed_owner_hex: string_field(&result, "feedOwnerAddressHex")?,
    })
}

fn bool_field(value: &JsValue, name: &str) -> Result<bool, String> {
    Reflect::get(value, &JsValue::from_str(name))
        .map_err(|_| format!("missing {name}"))?
        .as_bool()
        .ok_or_else(|| format!("{name} was not a bool"))
}

fn string_field(value: &JsValue, name: &str) -> Result<String, String> {
    Reflect::get(value, &JsValue::from_str(name))
        .map_err(|_| format!("missing {name}"))?
        .as_string()
        .ok_or_else(|| format!("{name} was not a string"))
}
