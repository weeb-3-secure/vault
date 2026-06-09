use crate::database::{VaultStorage, normalize_wallet_address_hex};
use crate::failures::{VaultError, js_err};
use crate::schema::{
    STORE_TEMP_AUTH_GRANTS, TempAuthGrant, TempAuthGrantInput, TempAuthProof,
    TempAuthSignedRequest, VaultConfig, VaultPermission, WalletTempAuthConfirmation,
};
use alloy_primitives::Signature as EthSignature;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use js_sys::{Array, Date, Function, Object, Promise, Reflect};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::str::FromStr;
use wasm_bindgen::JsCast;
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::JsFuture;
use zeroize::Zeroize;

pub struct TempAuthPermissionCheck<'a> {
    pub client_origin: &'a str,
    pub request_id: &'a str,
    pub op: &'a str,
    pub app_id: &'a str,
    pub network_id: &'a Option<u64>,
    pub manifest_hash: &'a Option<String>,
    pub permission: VaultPermission,
    pub proof: &'a TempAuthProof,
    pub payload: &'a Value,
}

struct TempAuthSignatureCheck<'a> {
    client_origin: &'a str,
    request_id: &'a str,
    op: &'a str,
    app_id: &'a str,
    network_id: &'a Option<u64>,
    manifest_hash: &'a Option<String>,
    public_key_hex: &'a str,
    proof: &'a TempAuthProof,
    payload: &'a Value,
}

pub(crate) struct TempAuthSigner {
    key: Option<SigningKey>,
}

impl TempAuthSigner {
    pub(crate) fn new() -> Result<TempAuthSigner, JsValue> {
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed)
            .map_err(|e| JsValue::from_str(&format!("temp auth random failed: {e:?}")))?;
        let key = SigningKey::from_bytes(&seed);
        seed.zeroize();
        Ok(Self { key: Some(key) })
    }
    pub(crate) fn public_key_hex(&self) -> Result<String, JsValue> {
        let Some(key) = &self.key else {
            return Err(JsValue::from_str("temp auth key has been forgotten"));
        };
        Ok(hex::encode(key.verifying_key().to_bytes()))
    }
    pub(crate) fn sign_utf8(&self, message: String) -> Result<String, JsValue> {
        let Some(key) = &self.key else {
            return Err(JsValue::from_str("temp auth key has been forgotten"));
        };
        Ok(hex::encode(key.sign(message.as_bytes()).to_bytes()))
    }
    pub(crate) fn forget(&mut self) {
        self.key = None;
    }
}

pub fn payload_hash_hex(payload: &Value) -> Result<String, VaultError> {
    Ok(hex::encode(Sha256::digest(stable_json(payload).as_bytes())))
}

pub(crate) fn stable_json(value: &Value) -> String {
    match value {
        Value::Null => "null".to_string(),
        Value::Bool(v) => {
            if *v {
                "true".to_string()
            } else {
                "false".to_string()
            }
        }
        Value::Number(n) => n.to_string(),
        Value::String(s) => serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_string()),
        Value::Array(values) => format!(
            "[{}]",
            values.iter().map(stable_json).collect::<Vec<_>>().join(",")
        ),
        Value::Object(map) => {
            let mut keys = map.keys().collect::<Vec<_>>();
            keys.sort();
            let inner = keys
                .into_iter()
                .map(|k| {
                    let key = serde_json::to_string(k).unwrap_or_else(|_| "\"\"".to_string());
                    format!("{key}:{}", stable_json(&map[k]))
                })
                .collect::<Vec<_>>()
                .join(",");
            format!("{{{inner}}}")
        }
    }
}

pub async fn authorize_temp_auth(
    storage: &VaultStorage,
    config: &VaultConfig,
    client_origin: &str,
    input: TempAuthGrantInput,
) -> Result<TempAuthGrant, VaultError> {
    crate::auth_scope::validate_temp_auth_network_scope(&input)?;
    let public_key_hex = normalize_public_key_hex(&input.temp_auth_public_key_hex)?;
    if !config.trusted_shell_build_ids.is_empty() {
        let Some(build_id) = input.shell_build_id.as_ref() else {
            return Err(VaultError::denied("official shell build id is required"));
        };
        if !config
            .trusted_shell_build_ids
            .iter()
            .any(|id| id == build_id)
        {
            return Err(VaultError::denied(format!(
                "untrusted shell build id: {build_id}"
            )));
        }
    }
    let now = Date::now();
    let ttl = if input.ttl_ms == 0 {
        12 * 60 * 60 * 1000
    } else {
        input.ttl_ms
    } as f64;
    let expires_at_ms = now + ttl;
    let authorization_payload = serde_json::json!({
        "kind": "weeb3-secure-temp-auth-wallet-authorization-v1",
        "vaultOrigin": config.vault_origin,
        "clientOrigin": client_origin,
        "appId": input.app_id,
        "networkId": input.network_id,
        "manifestHash": input.manifest_hash,
        "tempAuthPublicKeyHex": public_key_hex,
        "shellBuildId": input.shell_build_id,
        "shellInstanceNonce": input.shell_instance_nonce,
        "permissions": input.permissions,
        "allowedTopics": input.allowed_topics,
        "createdAtMs": now,
        "expiresAtMs": expires_at_ms,
    });
    let confirmation: WalletTempAuthConfirmation = if config.require_confirm_for_temp_auth {
        authorize_with_eip1193_wallet(&authorization_payload).await?
    } else {
        WalletTempAuthConfirmation {
            wallet_address_hex: "0000000000000000000000000000000000000000".to_string(),
            signature_hex: "dev-no-wallet-confirmation".to_string(),
            message: wallet_authorization_message(&authorization_payload),
        }
    };
    let wallet_address_hex = if config.require_confirm_for_temp_auth {
        verify_wallet_confirmation(&confirmation, &authorization_payload)?
    } else {
        confirmation.wallet_address_hex.clone()
    };
    let grant = TempAuthGrant {
        client_origin: client_origin.to_string(),
        app_id: input.app_id,
        network_id: input.network_id,
        manifest_hash: input.manifest_hash,
        temp_auth_public_key_hex: public_key_hex.clone(),
        shell_build_id: input.shell_build_id,
        shell_instance_nonce: input.shell_instance_nonce,
        permissions: input.permissions,
        allowed_topics: input.allowed_topics,
        wallet_address_hex,
        wallet_authorization_message: confirmation.message,
        wallet_authorization_signature_hex: confirmation.signature_hex,
        revoked: false,
        created_at_ms: now,
        expires_at_ms,
        last_used_at_ms: now,
    };
    storage
        .set_json(STORE_TEMP_AUTH_GRANTS, &public_key_hex, &grant)
        .await?;
    Ok(grant)
}

async fn authorize_with_eip1193_wallet(
    authorization_payload: &Value,
) -> Result<WalletTempAuthConfirmation, VaultError> {
    let accounts = ethereum_request("eth_requestAccounts", None)
        .await
        .map_err(js_err)?;
    let account_values = Array::from(&accounts);
    let wallet_address_hex = account_values
        .get(0)
        .as_string()
        .ok_or_else(|| VaultError::denied("wallet returned no account"))?;
    let message = wallet_authorization_message(authorization_payload);
    let params = Array::new();
    params.push(&JsValue::from_str(&message));
    params.push(&JsValue::from_str(&wallet_address_hex));
    let signature = ethereum_request("personal_sign", Some(params.into()))
        .await
        .map_err(js_err)?;
    let signature_hex = signature
        .as_string()
        .ok_or_else(|| VaultError::denied("wallet returned no signature"))?;
    Ok(WalletTempAuthConfirmation {
        wallet_address_hex,
        signature_hex,
        message,
    })
}

async fn ethereum_request(method: &str, params: Option<JsValue>) -> Result<JsValue, JsValue> {
    let window = web_sys::window().ok_or_else(|| JsValue::from_str("no window"))?;
    let ethereum = Reflect::get(window.as_ref(), &JsValue::from_str("ethereum"))?;
    if ethereum.is_null() || ethereum.is_undefined() {
        return Err(JsValue::from_str(
            "No EIP-1193 wallet provider found for temp-auth confirmation",
        ));
    }
    let request = Reflect::get(&ethereum, &JsValue::from_str("request"))?.dyn_into::<Function>()?;
    let args = Object::new();
    Reflect::set(
        args.as_ref(),
        &JsValue::from_str("method"),
        &JsValue::from_str(method),
    )?;
    if let Some(params) = params {
        Reflect::set(args.as_ref(), &JsValue::from_str("params"), &params)?;
    }
    let promise = request
        .call1(&ethereum, args.as_ref())?
        .dyn_into::<Promise>()?;
    JsFuture::from(promise).await
}

fn verify_wallet_confirmation(
    confirmation: &WalletTempAuthConfirmation,
    authorization_payload: &Value,
) -> Result<String, VaultError> {
    let wallet_address_hex = normalize_wallet_address_hex(&confirmation.wallet_address_hex)?;
    let expected_message = wallet_authorization_message(authorization_payload);

    if confirmation.message != expected_message {
        return Err(VaultError::denied(
            "wallet authorization message did not match vault payload",
        ));
    }

    let signature = EthSignature::from_str(&confirmation.signature_hex).map_err(|e| {
        VaultError::denied(format!("invalid wallet authorization signature: {e:?}"))
    })?;
    let recovered = signature
        .recover_address_from_msg(confirmation.message.as_bytes())
        .map_err(|e| {
            VaultError::denied(format!(
                "wallet authorization signature recovery failed: {e:?}"
            ))
        })?;
    let recovered_hex = hex::encode(recovered);
    if recovered_hex != wallet_address_hex {
        return Err(VaultError::denied(
            "wallet authorization signature did not recover to the reported wallet",
        ));
    }

    Ok(wallet_address_hex)
}

fn wallet_authorization_message(authorization_payload: &Value) -> String {
    let client_origin = payload_string(authorization_payload, "clientOrigin");
    let vault_origin = payload_string(authorization_payload, "vaultOrigin");
    let app_id = payload_string(authorization_payload, "appId");
    let network_id = payload_network_id(authorization_payload, "networkId");
    let manifest_hash = payload_optional_string(authorization_payload, "manifestHash");
    let permissions = payload_string_list(authorization_payload, "permissions");
    let allowed_topics = payload_string_list(authorization_payload, "allowedTopics");
    let temp_auth_public_key = payload_string(authorization_payload, "tempAuthPublicKeyHex");
    let expires_at_ms = payload_number(authorization_payload, "expiresAtMs");
    let machine_readable = stable_json(authorization_payload);

    [
        "weeb-3-secure vault authorization".to_string(),
        format!(
            "You are giving this origin permission to request weeb-3-secure signing and key-management functions:\n{client_origin}"
        ),
        format!("Vault origin holding the private keys:\n{vault_origin}"),
        "This permission is scoped to the wallet you are signing with. The vault keys are wallet-scoped, not origin-scoped; another origin can use the same wallet-scoped keys only after you sign a separate authorization for that origin.".to_string(),
        "Private keys stay in the weeb-3-secure origin. This does not grant Swarm push/retrieve capability or on-chain transaction permission.".to_string(),
        format!("Allowed vault functions:\n{permissions}"),
        format!("Allowed feed topics:\n{allowed_topics}"),
        format!("App id:\n{app_id}"),
        format!("Swarm network id:\n{network_id}"),
        format!("Manifest hash:\n{manifest_hash}"),
        format!("Temporary authorization public key:\n{temp_auth_public_key}"),
        format!("Expires at Unix milliseconds:\n{expires_at_ms}"),
        format!("Machine-readable authorization:\n{machine_readable}"),
    ]
    .join("\n\n")
}

fn payload_string(payload: &Value, name: &str) -> String {
    payload
        .get(name)
        .and_then(Value::as_str)
        .unwrap_or("(missing)")
        .to_string()
}

fn payload_optional_string(payload: &Value, name: &str) -> String {
    payload
        .get(name)
        .and_then(Value::as_str)
        .unwrap_or("(none)")
        .to_string()
}

fn payload_network_id(payload: &Value, name: &str) -> String {
    match payload.get(name).and_then(Value::as_u64) {
        Some(1) => "1 (mainnet)".to_string(),
        Some(10) => "10 (testnet)".to_string(),
        Some(value) => value.to_string(),
        None => "(none)".to_string(),
    }
}

fn payload_string_list(payload: &Value, name: &str) -> String {
    let Some(values) = payload.get(name).and_then(Value::as_array) else {
        return "(none)".to_string();
    };
    let lines = values
        .iter()
        .filter_map(Value::as_str)
        .map(|value| format!("- {value}"))
        .collect::<Vec<_>>();
    if lines.is_empty() {
        "(none)".to_string()
    } else {
        lines.join("\n")
    }
}

fn payload_number(payload: &Value, name: &str) -> String {
    payload
        .get(name)
        .and_then(Value::as_f64)
        .map(|value| format!("{value:.0}"))
        .unwrap_or_else(|| "(missing)".to_string())
}

pub async fn revoke_temp_auth(
    storage: &VaultStorage,
    public_key_hex: &str,
) -> Result<TempAuthGrant, VaultError> {
    let key = normalize_public_key_hex(public_key_hex)?;
    let mut grant: TempAuthGrant = storage
        .get_json(STORE_TEMP_AUTH_GRANTS, &key)
        .await?
        .ok_or_else(|| VaultError::not_found("temp auth grant not found"))?;
    grant.revoked = true;
    grant.last_used_at_ms = Date::now();
    storage
        .set_json(STORE_TEMP_AUTH_GRANTS, &key, &grant)
        .await?;
    Ok(grant)
}

pub async fn require_temp_auth_permission(
    storage: &VaultStorage,
    config: &VaultConfig,
    check: TempAuthPermissionCheck<'_>,
) -> Result<TempAuthGrant, VaultError> {
    let public_key_hex = normalize_public_key_hex(&check.proof.public_key_hex)?;
    let mut grant: TempAuthGrant = storage
        .get_json(STORE_TEMP_AUTH_GRANTS, &public_key_hex)
        .await?
        .ok_or_else(|| VaultError::denied("temp auth grant not found"))?;
    if grant.revoked {
        return Err(VaultError::denied("temp auth grant has been revoked"));
    }
    if grant.client_origin != check.client_origin {
        return Err(VaultError::denied("temp auth grant origin mismatch"));
    }
    if grant.app_id != check.app_id || grant.manifest_hash != *check.manifest_hash {
        return Err(VaultError::denied("temp auth grant app identity mismatch"));
    }
    if grant.network_id != *check.network_id {
        return Err(VaultError::denied("temp auth grant network mismatch"));
    }
    let now = Date::now();
    if now > grant.expires_at_ms {
        return Err(VaultError::denied("temp auth grant expired"));
    }
    if !grant.permissions.contains(&check.permission) {
        return Err(VaultError::denied(format!(
            "temp auth grant lacks {:?}",
            check.permission
        )));
    }
    verify_request_signature(
        config,
        TempAuthSignatureCheck {
            client_origin: check.client_origin,
            request_id: check.request_id,
            op: check.op,
            app_id: check.app_id,
            network_id: check.network_id,
            manifest_hash: check.manifest_hash,
            public_key_hex: &public_key_hex,
            proof: check.proof,
            payload: check.payload,
        },
    )?;
    grant.last_used_at_ms = now;
    storage
        .set_json(STORE_TEMP_AUTH_GRANTS, &public_key_hex, &grant)
        .await?;
    Ok(grant)
}

pub fn require_topic(grant: &TempAuthGrant, topic: &str) -> Result<(), VaultError> {
    if grant
        .allowed_topics
        .iter()
        .any(|allowed| allowed == "*" || allowed == topic)
    {
        return Ok(());
    }
    Err(VaultError::denied(format!(
        "topic is not allowed for app {}",
        grant.app_id
    )))
}

fn verify_request_signature(
    config: &VaultConfig,
    check: TempAuthSignatureCheck<'_>,
) -> Result<(), VaultError> {
    let signed: TempAuthSignedRequest = serde_json::from_str(&check.proof.signed_request_json)
        .map_err(|e| VaultError::denied(format!("invalid temp auth signed request json: {e:?}")))?;
    if signed.protocol != "weeb3-tempauth-request-v1" {
        return Err(VaultError::denied("wrong temp auth request protocol"));
    }
    if signed.vault_origin != config.vault_origin {
        return Err(VaultError::denied(
            "wrong vault origin in temp auth request",
        ));
    }
    if signed.client_origin != check.client_origin {
        return Err(VaultError::denied(
            "wrong client origin in temp auth request",
        ));
    }
    if signed.request_id != check.request_id
        || signed.op != check.op
        || signed.app_id != check.app_id
        || signed.network_id != *check.network_id
        || signed.manifest_hash != *check.manifest_hash
    {
        return Err(VaultError::denied(
            "temp auth signed envelope does not match request",
        ));
    }
    let now = Date::now();
    if signed.issued_at_ms > now + 10_000.0 {
        return Err(VaultError::denied("temp auth request issued in the future"));
    }
    if now - signed.issued_at_ms > config.temp_auth_request_max_age_ms as f64 {
        return Err(VaultError::denied("temp auth request signature is too old"));
    }
    if signed.payload_hash_hex != payload_hash_hex(check.payload)? {
        return Err(VaultError::denied("temp auth payload hash mismatch"));
    }
    let key_vec = decode_ed25519_public_key(check.public_key_hex)?;
    let key_arr: [u8; 32] = key_vec
        .try_into()
        .map_err(|_| VaultError::denied("bad public key length"))?;
    let verifying_key = VerifyingKey::from_bytes(&key_arr)
        .map_err(|e| VaultError::denied(format!("invalid temp auth public key: {e:?}")))?;
    let sig_bytes = hex::decode(
        check
            .proof
            .signature_hex
            .strip_prefix("0x")
            .unwrap_or(&check.proof.signature_hex),
    )
    .map_err(|e| VaultError::denied(format!("invalid temp auth signature hex: {e:?}")))?;
    let signature = Signature::from_slice(&sig_bytes)
        .map_err(|e| VaultError::denied(format!("invalid temp auth signature bytes: {e:?}")))?;
    verifying_key
        .verify(check.proof.signed_request_json.as_bytes(), &signature)
        .map_err(|e| VaultError::denied(format!("temp auth signature verification failed: {e:?}")))
}

pub fn normalize_public_key_hex(value: &str) -> Result<String, VaultError> {
    Ok(hex::encode(decode_ed25519_public_key(value)?))
}
fn decode_ed25519_public_key(value: &str) -> Result<Vec<u8>, VaultError> {
    let cleaned = value.strip_prefix("0x").unwrap_or(value);
    let decoded = hex::decode(cleaned)
        .map_err(|e| VaultError::internal(format!("invalid temp auth public key hex: {e:?}")))?;
    if decoded.len() != 32 {
        return Err(VaultError::internal(format!(
            "temp auth public key must be 32 bytes, got {}",
            decoded.len()
        )));
    }
    Ok(decoded)
}
