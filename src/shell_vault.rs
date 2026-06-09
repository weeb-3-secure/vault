use crate::authorization::{TempAuthSigner, payload_hash_hex, stable_json};
use crate::schema::{
    SessionInit, SessionKind, SessionReady, VAULT_PROTOCOL_VERSION, VaultResponse,
};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use futures_channel::oneshot;
use futures_util::FutureExt;
use futures_util::future::{Either, select};
use js_sys::{Array, Math, Promise, Reflect, Uint8Array};
use serde_json::{Value, json};
use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;
use wasm_bindgen::JsCast;
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::JsFuture;
use web_sys::{MessageChannel, MessageEvent, MessagePort};

const DEFAULT_VAULT_URL: &str = "https://weeb-3-secure.github.io/vault/";
const DEFAULT_CLIENT_NAME: &str = "official-weeb-3-shell";
const DEFAULT_POPUP_NAME: &str = "weeb3-secure-vault";
const READY_TIMEOUT_MS: i32 = 600;
const RPC_TIMEOUT_MS: i32 = 120_000;

type PendingMap = Rc<RefCell<HashMap<String, oneshot::Sender<VaultResponse>>>>;
type MessageClosure = Closure<dyn FnMut(MessageEvent)>;
type ReadyListener = (oneshot::Receiver<SessionReady>, MessageClosure);

#[derive(Clone)]
struct ClientOptions {
    vault_url: String,
    target_origin: String,
    client_name: String,
    shell_build_id: Option<String>,
    shell_instance_nonce: String,
    popup_name: String,
}

struct ConnectedVault {
    port: MessagePort,
    vault_window: web_sys::Window,
    ready: SessionReady,
}

struct ClientInner {
    port: RefCell<MessagePort>,
    vault_window: RefCell<web_sys::Window>,
    target_origin: RefCell<String>,
    shell_build_id: RefCell<Option<String>>,
    shell_instance_nonce: RefCell<String>,
    options: RefCell<ClientOptions>,
    signer: RefCell<TempAuthSigner>,
    pending: PendingMap,
    on_message: RefCell<Option<MessageClosure>>,
    ready: RefCell<Option<SessionReady>>,
}

#[wasm_bindgen]
pub struct Weeb3SecureVaultClient {
    inner: Rc<ClientInner>,
}

#[wasm_bindgen]
impl Weeb3SecureVaultClient {
    #[wasm_bindgen(js_name = connect)]
    pub async fn connect(options: JsValue) -> Result<Weeb3SecureVaultClient, JsValue> {
        let options = ClientOptions::from_js(options)?;
        let connected = connect_vault(&options).await?;
        let pending = Rc::new(RefCell::new(HashMap::new()));
        let inner = Rc::new(ClientInner {
            port: RefCell::new(connected.port),
            vault_window: RefCell::new(connected.vault_window),
            target_origin: RefCell::new(options.target_origin.clone()),
            shell_build_id: RefCell::new(options.shell_build_id.clone()),
            shell_instance_nonce: RefCell::new(options.shell_instance_nonce.clone()),
            options: RefCell::new(options),
            signer: RefCell::new(TempAuthSigner::new()?),
            pending: pending.clone(),
            on_message: RefCell::new(None),
            ready: RefCell::new(Some(connected.ready)),
        });
        attach_response_handler(&inner)?;
        Ok(Self { inner })
    }

    #[wasm_bindgen(js_name = forgetTempAuth)]
    pub fn forget_temp_auth(&self) {
        self.inner.signer.borrow_mut().forget();
    }

    #[wasm_bindgen(js_name = tempAuthPublicKeyHex)]
    pub fn temp_auth_public_key_hex(&self) -> Result<String, JsValue> {
        self.inner.signer.borrow().public_key_hex()
    }

    #[wasm_bindgen(js_name = ping)]
    pub async fn ping(&self) -> Result<JsValue, JsValue> {
        self.rpc("ping", json!({})).await
    }

    #[wasm_bindgen(js_name = getBatchState)]
    pub async fn get_batch_state(&self) -> Result<JsValue, JsValue> {
        self.rpc("getBatchState", json!({})).await
    }

    #[wasm_bindgen(js_name = authorizeTempAuth)]
    pub async fn authorize_temp_auth(&self, options: JsValue) -> Result<JsValue, JsValue> {
        let app_id = string_prop(&options, "appId").unwrap_or_else(|| DEFAULT_CLIENT_NAME.into());
        let network_id = optional_u64_prop(&options, "networkId");
        let manifest_hash = nullable_string_prop(&options, "manifestHash");
        let permissions = value_prop(&options, "permissions")
            .and_then(|value| serde_wasm_bindgen::from_value::<Value>(value).ok())
            .unwrap_or_else(default_permissions);
        let allowed_topics = value_prop(&options, "allowedTopics")
            .and_then(|value| serde_wasm_bindgen::from_value::<Value>(value).ok())
            .unwrap_or_else(|| json!(["*"]));
        let ttl_ms = u64_prop(&options, "ttlMs").unwrap_or(6 * 60 * 60 * 1000);
        let temp_auth_public_key_hex = self.inner.signer.borrow().public_key_hex()?;
        let message = json!({
            "grant": {
                "appId": app_id,
                "networkId": network_id,
                "manifestHash": manifest_hash,
                "tempAuthPublicKeyHex": temp_auth_public_key_hex,
                "shellBuildId": self.inner.shell_build_id.borrow().clone(),
                "shellInstanceNonce": self.inner.shell_instance_nonce.borrow().clone(),
                "permissions": permissions,
                "allowedTopics": allowed_topics,
                "ttlMs": ttl_ms,
            }
        });
        self.rpc("authorizeTempAuth", message).await
    }

    #[wasm_bindgen(js_name = revokeTempAuth)]
    pub async fn revoke_temp_auth(&self) -> Result<JsValue, JsValue> {
        let public_key_hex = self.inner.signer.borrow().public_key_hex()?;
        self.rpc("revokeTempAuth", json!({ "publicKeyHex": public_key_hex }))
            .await
    }

    #[wasm_bindgen(js_name = checkBatchState)]
    pub async fn check_batch_state(&self, options: JsValue) -> Result<JsValue, JsValue> {
        let network_id = required_network_id(&options, "checkBatchState")?;
        let payload = json!({ "networkId": network_id });
        self.authed_rpc(
            "checkBatchState",
            identity(&options),
            payload.clone(),
            payload,
        )
        .await
    }

    #[wasm_bindgen(js_name = prepareBatchPurchase)]
    pub async fn prepare_batch_purchase(&self, options: JsValue) -> Result<JsValue, JsValue> {
        let network_id = required_network_id(&options, "prepareBatchPurchase")?;
        let payload = json!({
            "networkId": network_id,
            "depth": u8_prop(&options, "depth").ok_or_else(|| JsValue::from_str("depth is required"))?,
            "validityDays": u64_prop(&options, "validityDays").ok_or_else(|| JsValue::from_str("validityDays is required"))?,
        });
        self.authed_rpc(
            "prepareBatchPurchase",
            identity(&options),
            payload.clone(),
            payload,
        )
        .await
    }

    #[wasm_bindgen(js_name = commitBatchPurchase)]
    pub async fn commit_batch_purchase(&self, options: JsValue) -> Result<JsValue, JsValue> {
        let network_id = required_network_id(&options, "commitBatchPurchase")?;
        let batch_id_hex = required_hex_prop(&options, "batchIdHex")?;
        let payload = json!({
            "networkId": network_id,
            "batchIdHex": batch_id_hex,
            "batchBucketLimit": u32_prop(&options, "batchBucketLimit").ok_or_else(|| JsValue::from_str("batchBucketLimit is required"))?,
            "batchDepth": optional_u8_prop(&options, "batchDepth"),
            "batchValidUntilMs": optional_f64_prop(&options, "batchValidUntilMs"),
        });
        self.authed_rpc(
            "commitBatchPurchase",
            identity(&options),
            payload.clone(),
            payload,
        )
        .await
    }

    #[wasm_bindgen(js_name = ensureFeedOwner)]
    pub async fn ensure_feed_owner(&self, options: JsValue) -> Result<JsValue, JsValue> {
        self.authed_rpc("ensureFeedOwner", identity(&options), json!({}), json!({}))
            .await
    }

    #[wasm_bindgen(js_name = loadFeedOwner)]
    pub async fn load_feed_owner(&self, options: JsValue) -> Result<JsValue, JsValue> {
        self.authed_rpc("loadFeedOwner", identity(&options), json!({}), json!({}))
            .await
    }

    #[wasm_bindgen(js_name = stampChunk)]
    pub async fn stamp_chunk(&self, options: JsValue) -> Result<JsValue, JsValue> {
        let network_id = required_network_id(&options, "stampChunk")?;
        let chunk_address_hex = bytes_or_hex_prop(&options, "chunkAddress")
            .or_else(|| string_prop(&options, "chunkAddressHex").map(strip_0x))
            .ok_or_else(|| JsValue::from_str("chunkAddress is required"))?;
        let payload = json!({ "networkId": network_id, "chunkAddressHex": chunk_address_hex });
        self.authed_rpc("stampChunk", identity(&options), payload.clone(), payload)
            .await
    }

    #[wasm_bindgen(js_name = resetStamp)]
    pub async fn reset_stamp(&self, options: JsValue) -> Result<JsValue, JsValue> {
        let network_id = required_network_id(&options, "resetStamp")?;
        let payload = json!({ "networkId": network_id });
        self.authed_rpc("resetStamp", identity(&options), payload.clone(), payload)
            .await
    }

    #[wasm_bindgen(js_name = createFeedUpdateSocWithStamp)]
    pub async fn create_feed_update_soc_with_stamp(
        &self,
        options: JsValue,
    ) -> Result<JsValue, JsValue> {
        let network_id = required_network_id(&options, "createFeedUpdateSocWithStamp")?;
        let topic =
            string_prop(&options, "topic").ok_or_else(|| JsValue::from_str("topic is required"))?;
        let feed_index = u64_prop(&options, "feedIndex")
            .ok_or_else(|| JsValue::from_str("feedIndex is required"))?;
        let wrapped_content_b64 = string_prop(&options, "wrappedContentB64")
            .or_else(|| bytes_prop(&options, "wrappedContent").map(|bytes| B64.encode(bytes)))
            .ok_or_else(|| JsValue::from_str("wrappedContent is required"))?;
        let payload = json!({
            "networkId": network_id,
            "topic": topic,
            "feedIndex": feed_index,
            "wrappedContentB64": wrapped_content_b64,
        });
        self.authed_rpc(
            "createFeedUpdateSocWithStamp",
            identity(&options),
            payload.clone(),
            payload,
        )
        .await
    }

    #[wasm_bindgen(js_name = putMigratedSecrets)]
    pub async fn put_migrated_secrets(&self, options: JsValue) -> Result<JsValue, JsValue> {
        let network_id = required_network_id(&options, "putMigratedSecrets")?;
        let payload = json!({
            "networkId": network_id,
            "batchIdHex": nullable_hex_prop(&options, "batchIdHex"),
            "batchOwnerKeyHex": nullable_hex_prop(&options, "batchOwnerKeyHex"),
            "batchBucketLimit": optional_u32_prop(&options, "batchBucketLimit"),
            "feedOwnerKeyHex": nullable_hex_prop(&options, "feedOwnerKeyHex"),
        });
        self.authed_rpc(
            "putMigratedSecrets",
            identity(&options),
            payload.clone(),
            payload,
        )
        .await
    }
}

impl Weeb3SecureVaultClient {
    async fn ensure_connected(&self) -> Result<(), JsValue> {
        if !window_is_closed(&self.inner.vault_window.borrow())? {
            return Ok(());
        }
        let options = self.inner.options.borrow().clone();
        let connected = connect_vault(&options).await?;
        *self.inner.port.borrow_mut() = connected.port;
        *self.inner.vault_window.borrow_mut() = connected.vault_window;
        *self.inner.ready.borrow_mut() = Some(connected.ready);
        self.inner.pending.borrow_mut().clear();
        attach_response_handler(&self.inner)
    }

    async fn rpc(&self, op: &str, message: Value) -> Result<JsValue, JsValue> {
        self.ensure_connected().await?;
        let request_id = request_id()?;
        let mut request = message;
        request["op"] = Value::String(op.to_string());
        request["requestId"] = Value::String(request_id.clone());
        let response = self.post_request(request_id, request).await?;
        response_to_js(response)
    }

    async fn authed_rpc(
        &self,
        op: &str,
        identity: RequestIdentity,
        payload: Value,
        message: Value,
    ) -> Result<JsValue, JsValue> {
        self.ensure_connected().await?;
        let request_id = request_id()?;
        let auth = self.make_auth(op, &request_id, &identity, &payload)?;
        let mut request = message;
        request["op"] = Value::String(op.to_string());
        request["requestId"] = Value::String(request_id.clone());
        request["appId"] = Value::String(identity.app_id);
        if let Some(network_id) = identity.network_id {
            request["networkId"] = Value::Number(network_id.into());
        }
        request["manifestHash"] = identity
            .manifest_hash
            .map(Value::String)
            .unwrap_or(Value::Null);
        request["auth"] = auth;
        let response = self.post_request(request_id, request).await?;
        response_to_js(response)
    }

    async fn post_request(
        &self,
        request_id: String,
        request: Value,
    ) -> Result<VaultResponse, JsValue> {
        let (tx, rx) = oneshot::channel();
        self.inner
            .pending
            .borrow_mut()
            .insert(request_id.clone(), tx);
        let value = serde_wasm_bindgen::to_value(&request)
            .map_err(|e| JsValue::from_str(&format!("vault request encode failed: {e}")))?;
        if let Err(error) = self.inner.port.borrow().post_message(&value) {
            self.inner.pending.borrow_mut().remove(&request_id);
            return Err(error);
        }
        wait_response_or_timeout(rx, RPC_TIMEOUT_MS).await
    }

    fn make_auth(
        &self,
        op: &str,
        request_id: &str,
        identity: &RequestIdentity,
        payload: &Value,
    ) -> Result<Value, JsValue> {
        let public_key_hex = self.inner.signer.borrow().public_key_hex()?;
        let signed = json!({
            "protocol": "weeb3-tempauth-request-v1",
            "vaultOrigin": self.inner.target_origin.borrow().clone(),
            "clientOrigin": web_sys::window()
                .ok_or_else(|| JsValue::from_str("no window"))?
                .location()
                .origin()?,
            "requestId": request_id,
            "op": op,
            "appId": identity.app_id,
            "networkId": identity.network_id,
            "manifestHash": identity.manifest_hash,
            "payloadHashHex": payload_hash_hex(payload).map_err(|e| JsValue::from_str(&e.message))?,
            "issuedAtMs": js_sys::Date::now(),
        });
        let signed_request_json = stable_json(&signed);
        let signature_hex = self
            .inner
            .signer
            .borrow()
            .sign_utf8(signed_request_json.clone())?;
        Ok(json!({
            "publicKeyHex": public_key_hex,
            "signedRequestJson": signed_request_json,
            "signatureHex": signature_hex,
        }))
    }
}

impl ClientOptions {
    fn from_js(options: JsValue) -> Result<Self, JsValue> {
        let vault_url =
            string_prop(&options, "vaultUrl").unwrap_or_else(|| DEFAULT_VAULT_URL.into());
        let target_origin = string_prop(&options, "targetOrigin")
            .or_else(|| web_sys::Url::new(&vault_url).ok().map(|url| url.origin()))
            .ok_or_else(|| JsValue::from_str("invalid vaultUrl"))?;
        Ok(Self {
            vault_url,
            target_origin,
            client_name: string_prop(&options, "clientName")
                .unwrap_or_else(|| DEFAULT_CLIENT_NAME.into()),
            shell_build_id: nullable_string_prop(&options, "shellBuildId"),
            shell_instance_nonce: string_prop(&options, "shellInstanceNonce")
                .unwrap_or_else(randomish_nonce),
            popup_name: string_prop(&options, "popupName")
                .unwrap_or_else(|| DEFAULT_POPUP_NAME.into()),
        })
    }
}

#[derive(Clone)]
struct RequestIdentity {
    app_id: String,
    network_id: Option<u64>,
    manifest_hash: Option<String>,
}

fn identity(options: &JsValue) -> RequestIdentity {
    RequestIdentity {
        app_id: string_prop(options, "appId").unwrap_or_else(|| DEFAULT_CLIENT_NAME.into()),
        network_id: optional_u64_prop(options, "networkId"),
        manifest_hash: nullable_string_prop(options, "manifestHash"),
    }
}

fn required_network_id(options: &JsValue, op: &str) -> Result<u64, JsValue> {
    match optional_u64_prop(options, "networkId") {
        Some(0) => Err(JsValue::from_str(&format!(
            "{op} requires a nonzero networkId"
        ))),
        Some(network_id) => Ok(network_id),
        None => Err(JsValue::from_str(&format!("{op} requires networkId"))),
    }
}

async fn connect_vault(options: &ClientOptions) -> Result<ConnectedVault, JsValue> {
    let window = web_sys::window().ok_or_else(|| JsValue::from_str("no window"))?;
    let vault_window = window
        .open_with_url_and_target_and_features(
            &options.vault_url,
            &options.popup_name,
            "popup,width=580,height=780",
        )?
        .ok_or_else(|| {
            JsValue::from_str("Could not open weeb-3-secure popup. A user gesture may be required.")
        })?;

    let mut last_error = JsValue::from_str("weeb-3-secure vault did not become ready");
    for _ in 0..30 {
        let channel = MessageChannel::new()?;
        let (ready_rx, ready_listener) = listen_for_ready(&channel.port1())?;
        let init = SessionInit {
            kind: "weeb3SecureVaultInit".to_string(),
            protocol: VAULT_PROTOCOL_VERSION,
            client_name: Some(options.client_name.clone()),
            session_kind: Some(SessionKind::OfficialShell),
            shell_build_id: options.shell_build_id.clone(),
            shell_instance_nonce: Some(options.shell_instance_nonce.clone()),
        };
        let init_js = serde_wasm_bindgen::to_value(&init)
            .map_err(|e| JsValue::from_str(&format!("session init encode failed: {e}")))?;
        let transfer = Array::new();
        transfer.push(&channel.port2());
        vault_window.post_message_with_transfer(&init_js, &options.target_origin, &transfer)?;
        match wait_ready_or_timeout(ready_rx, READY_TIMEOUT_MS).await {
            Ok(ready) => {
                channel.port1().remove_event_listener_with_callback(
                    "message",
                    ready_listener.as_ref().unchecked_ref(),
                )?;
                return Ok(ConnectedVault {
                    port: channel.port1(),
                    vault_window,
                    ready,
                });
            }
            Err(error) => {
                last_error = error;
                channel.port1().close();
                sleep_ms(250).await;
            }
        }
    }
    Err(last_error)
}

fn listen_for_ready(port: &MessagePort) -> Result<ReadyListener, JsValue> {
    let (tx, rx) = oneshot::channel();
    let sender = Rc::new(RefCell::new(Some(tx)));
    let closure = Closure::<dyn FnMut(MessageEvent)>::new({
        let sender = sender.clone();
        move |event: MessageEvent| {
            let Ok(ready) = serde_wasm_bindgen::from_value::<SessionReady>(event.data()) else {
                return;
            };
            if ready.kind == "weeb3SecureVaultReady"
                && ready.protocol == VAULT_PROTOCOL_VERSION
                && let Some(tx) = sender.borrow_mut().take()
            {
                tx.send(ready).ok();
            }
        }
    });
    port.add_event_listener_with_callback("message", closure.as_ref().unchecked_ref())?;
    port.start();
    Ok((rx, closure))
}

fn attach_response_handler(inner: &Rc<ClientInner>) -> Result<(), JsValue> {
    let pending = inner.pending.clone();
    let closure = Closure::<dyn FnMut(MessageEvent)>::new(move |event: MessageEvent| {
        let Ok(response) = serde_wasm_bindgen::from_value::<VaultResponse>(event.data()) else {
            return;
        };
        let request_id = match &response {
            VaultResponse::Ok { request_id, .. }
            | VaultResponse::Denied { request_id, .. }
            | VaultResponse::NotFound { request_id }
            | VaultResponse::InternalError { request_id, .. } => request_id.clone(),
        };
        if let Some(tx) = pending.borrow_mut().remove(&request_id) {
            tx.send(response).ok();
        }
    });
    inner
        .port
        .borrow()
        .set_onmessage(Some(closure.as_ref().unchecked_ref()));
    inner.port.borrow().start();
    *inner.on_message.borrow_mut() = Some(closure);
    Ok(())
}

async fn wait_ready_or_timeout(
    rx: oneshot::Receiver<SessionReady>,
    timeout_ms: i32,
) -> Result<SessionReady, JsValue> {
    let ready =
        rx.map(|result| result.map_err(|_| JsValue::from_str("vault ready channel closed")));
    let timeout = sleep_ms(timeout_ms).map(|_| Err(JsValue::from_str("vault not ready yet")));
    futures_util::pin_mut!(ready);
    futures_util::pin_mut!(timeout);
    match select(ready, timeout).await {
        Either::Left((result, _)) | Either::Right((result, _)) => result,
    }
}

async fn wait_response_or_timeout(
    rx: oneshot::Receiver<VaultResponse>,
    timeout_ms: i32,
) -> Result<VaultResponse, JsValue> {
    let response =
        rx.map(|result| result.map_err(|_| JsValue::from_str("vault response channel closed")));
    let timeout = sleep_ms(timeout_ms).map(|_| Err(JsValue::from_str("vault request timed out")));
    futures_util::pin_mut!(response);
    futures_util::pin_mut!(timeout);
    match select(response, timeout).await {
        Either::Left((result, _)) | Either::Right((result, _)) => result,
    }
}

async fn sleep_ms(ms: i32) {
    let promise = Promise::new(&mut |resolve, _reject| {
        if let Some(window) = web_sys::window() {
            window
                .set_timeout_with_callback_and_timeout_and_arguments_0(resolve.unchecked_ref(), ms)
                .ok();
        }
    });
    JsFuture::from(promise).await.ok();
}

fn response_to_js(response: VaultResponse) -> Result<JsValue, JsValue> {
    match response {
        VaultResponse::Ok { result, .. } => serde_wasm_bindgen::to_value(&result)
            .map_err(|e| JsValue::from_str(&format!("vault response decode failed: {e}"))),
        VaultResponse::NotFound { .. } => Ok(json_to_js(json!({ "status": "notFound" }))?),
        VaultResponse::Denied { reason, .. } => Err(JsValue::from_str(&format!(
            "vault denied request: {reason}"
        ))),
        VaultResponse::InternalError { message, .. } => Err(JsValue::from_str(&message)),
    }
}

fn json_to_js(value: Value) -> Result<JsValue, JsValue> {
    serde_wasm_bindgen::to_value(&value)
        .map_err(|e| JsValue::from_str(&format!("json encode failed: {e}")))
}

fn window_is_closed(window: &web_sys::Window) -> Result<bool, JsValue> {
    Reflect::get(window.as_ref(), &JsValue::from_str("closed"))
        .map(|value| value.as_bool().unwrap_or(false))
}

fn default_permissions() -> Value {
    json!([
        "batchOwner",
        "stampChunk",
        "resetStamp",
        "socSign",
        "feedOwner",
        "migrateSecrets",
        "checkBatch"
    ])
}

fn request_id() -> Result<String, JsValue> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes)
        .map_err(|e| JsValue::from_str(&format!("request id random failed: {e:?}")))?;
    Ok(hex::encode(bytes))
}

fn randomish_nonce() -> String {
    format!("{}-{}", js_sys::Date::now(), Math::random())
}

fn value_prop(value: &JsValue, name: &str) -> Option<JsValue> {
    let prop = Reflect::get(value, &JsValue::from_str(name)).ok()?;
    if prop.is_null() || prop.is_undefined() {
        None
    } else {
        Some(prop)
    }
}

fn string_prop(value: &JsValue, name: &str) -> Option<String> {
    value_prop(value, name).and_then(|value| value.as_string())
}

fn nullable_string_prop(value: &JsValue, name: &str) -> Option<String> {
    string_prop(value, name)
}

fn u8_prop(value: &JsValue, name: &str) -> Option<u8> {
    value_prop(value, name)?.as_f64().map(|value| value as u8)
}

fn optional_u8_prop(value: &JsValue, name: &str) -> Option<u8> {
    u8_prop(value, name)
}

fn u32_prop(value: &JsValue, name: &str) -> Option<u32> {
    value_prop(value, name)?.as_f64().map(|value| value as u32)
}

fn optional_u32_prop(value: &JsValue, name: &str) -> Option<u32> {
    u32_prop(value, name)
}

fn u64_prop(value: &JsValue, name: &str) -> Option<u64> {
    value_prop(value, name)?.as_f64().map(|value| value as u64)
}

fn optional_u64_prop(value: &JsValue, name: &str) -> Option<u64> {
    u64_prop(value, name)
}

fn optional_f64_prop(value: &JsValue, name: &str) -> Option<f64> {
    value_prop(value, name)?.as_f64()
}

fn required_hex_prop(value: &JsValue, name: &str) -> Result<String, JsValue> {
    string_prop(value, name)
        .map(strip_0x)
        .ok_or_else(|| JsValue::from_str(&format!("{name} is required")))
}

fn nullable_hex_prop(value: &JsValue, name: &str) -> Option<String> {
    string_prop(value, name).map(strip_0x)
}

fn bytes_or_hex_prop(value: &JsValue, name: &str) -> Option<String> {
    let prop = value_prop(value, name)?;
    if let Some(s) = prop.as_string() {
        return Some(strip_0x(s));
    }
    bytes_from_js(&prop).map(hex::encode)
}

fn bytes_prop(value: &JsValue, name: &str) -> Option<Vec<u8>> {
    bytes_from_js(&value_prop(value, name)?)
}

fn bytes_from_js(value: &JsValue) -> Option<Vec<u8>> {
    if value.is_null() || value.is_undefined() {
        return None;
    }
    let bytes = Uint8Array::new(value);
    if bytes.length() == 0 {
        return Some(Vec::new());
    }
    Some(bytes.to_vec())
}

fn strip_0x(value: String) -> String {
    value.strip_prefix("0x").unwrap_or(&value).to_string()
}
