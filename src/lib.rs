mod auth_scope;
#[cfg(target_arch = "wasm32")]
mod authorization;
#[cfg(target_arch = "wasm32")]
pub mod database;
#[cfg(target_arch = "wasm32")]
mod document;
pub mod failures;
#[cfg(target_arch = "wasm32")]
mod messaging;
#[cfg(target_arch = "wasm32")]
pub mod operations;
pub mod schema;
#[cfg(target_arch = "wasm32")]
mod selftesting;
#[cfg(target_arch = "wasm32")]
mod shell_vault;
#[cfg(any(target_arch = "wasm32", test))]
#[cfg_attr(all(test, not(target_arch = "wasm32")), allow(dead_code))]
mod swarm_chunk;

#[cfg(target_arch = "wasm32")]
pub use database::VaultStorage;
pub use schema::*;
#[cfg(target_arch = "wasm32")]
pub use selftesting::run_function_test_report;
#[cfg(target_arch = "wasm32")]
pub use shell_vault::Weeb3SecureVaultClient;

#[cfg(target_arch = "wasm32")]
use crate::database::VaultStorage as Storage;
#[cfg(target_arch = "wasm32")]
use std::cell::RefCell;
#[cfg(target_arch = "wasm32")]
use std::collections::{HashSet, VecDeque};
#[cfg(target_arch = "wasm32")]
use std::rc::Rc;
#[cfg(target_arch = "wasm32")]
use wasm_bindgen::JsCast;
#[cfg(target_arch = "wasm32")]
use wasm_bindgen::prelude::*;
#[cfg(target_arch = "wasm32")]
use wasm_bindgen_futures::spawn_local;
#[cfg(target_arch = "wasm32")]
use web_sys::{MessageEvent, MessagePort};

#[cfg(target_arch = "wasm32")]
const TEMP_AUTH_REPLAY_CACHE_LIMIT: usize = 4096;

#[cfg(target_arch = "wasm32")]
#[derive(Default)]
struct TempAuthReplayCache {
    order: VecDeque<String>,
    seen: HashSet<String>,
}

#[cfg(target_arch = "wasm32")]
pub struct VaultApp {
    pub config: schema::VaultConfig,
    pub storage: Rc<Storage>,
    pub stamp_signer_cache: RefCell<operations::StampSignerCache>,
    temp_auth_replay_cache: RefCell<TempAuthReplayCache>,
}

#[cfg(target_arch = "wasm32")]
impl VaultApp {
    pub fn remember_temp_auth_request(
        &self,
        public_key_hex: &str,
        request_id: &str,
    ) -> Result<(), crate::failures::VaultError> {
        let public_key_hex = crate::authorization::normalize_public_key_hex(public_key_hex)?;
        let key = format!("{public_key_hex}:{request_id}");
        let mut cache = self.temp_auth_replay_cache.borrow_mut();
        if cache.seen.contains(&key) {
            return Err(crate::failures::VaultError::denied(
                "temp auth request was already used",
            ));
        }
        cache.seen.insert(key.clone());
        cache.order.push_back(key);
        while cache.order.len() > TEMP_AUTH_REPLAY_CACHE_LIMIT {
            if let Some(oldest) = cache.order.pop_front() {
                cache.seen.remove(&oldest);
            }
        }
        Ok(())
    }

    pub fn clear_stamp_signer_cache(&self) {
        self.stamp_signer_cache.borrow_mut().clear();
    }
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
pub async fn start_weeb3_secure_vault(config: JsValue) -> Result<(), JsValue> {
    let config: schema::VaultConfig = if config.is_null() || config.is_undefined() {
        schema::VaultConfig::default()
    } else {
        serde_wasm_bindgen::from_value(config)
            .map_err(|e| JsValue::from_str(&format!("invalid vault config: {e}")))?
    };

    start_vault_app(config).await
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen(js_name = startWeeb3SecureVaultFromPage)]
pub async fn start_weeb3_secure_vault_from_page() -> Result<(), JsValue> {
    let window = web_sys::window().ok_or_else(|| JsValue::from_str("no window"))?;
    let location = window.location();
    let params = web_sys::UrlSearchParams::new_with_str(&location.search()?)?;
    let mut config = schema::VaultConfig {
        vault_origin: location.origin()?,
        ..schema::VaultConfig::default()
    };
    config
        .allowed_client_origins
        .extend(get_all_params(&params, "allow"));
    config.trusted_shell_build_ids = get_all_params(&params, "trustedBuild");
    start_vault_app(config).await?;
    document::set_status(
        "Vault ready. Keep this window open during secure operations; the shell can reconnect if it closes.",
    );
    Ok(())
}

#[cfg(target_arch = "wasm32")]
fn get_all_params(params: &web_sys::UrlSearchParams, name: &str) -> Vec<String> {
    let values = params.get_all(name);
    (0..values.length())
        .filter_map(|i| values.get(i).as_string())
        .collect()
}

#[cfg(target_arch = "wasm32")]
async fn start_vault_app(config: schema::VaultConfig) -> Result<(), JsValue> {
    let storage = Storage::open()
        .await
        .map_err(|e| JsValue::from_str(&format!("vault storage failed: {e}")))?;

    let app = Rc::new(VaultApp {
        config,
        storage: Rc::new(storage),
        stamp_signer_cache: RefCell::new(operations::StampSignerCache::default()),
        temp_auth_replay_cache: RefCell::new(TempAuthReplayCache::default()),
    });
    install_message_listener(app)?;
    document::log("weeb-3-secure Rust/WASM vault ready");
    Ok(())
}

#[cfg(target_arch = "wasm32")]
fn install_message_listener(app: Rc<VaultApp>) -> Result<(), JsValue> {
    let window = web_sys::window().ok_or_else(|| JsValue::from_str("no window"))?;

    let closure = Closure::<dyn FnMut(MessageEvent)>::new({
        let app = app.clone();
        move |event: MessageEvent| {
            let app = app.clone();
            let origin = event.origin();

            if !app
                .config
                .allowed_client_origins
                .iter()
                .any(|allowed| allowed == &origin)
            {
                document::log(format!(
                    "ignored vault session from untrusted origin: {origin}"
                ));
                return;
            }

            let init: schema::SessionInit = match serde_wasm_bindgen::from_value(event.data()) {
                Ok(value) => value,
                Err(_) => return,
            };

            if init.kind != "weeb3SecureVaultInit"
                || init.protocol != schema::VAULT_PROTOCOL_VERSION
            {
                document::log("ignored incompatible vault session init");
                return;
            }

            let session_kind = init
                .session_kind
                .clone()
                .unwrap_or(schema::SessionKind::OfficialShell);
            if !matches!(session_kind, schema::SessionKind::OfficialShell) {
                document::log("ignored non-shell vault session init");
                return;
            }

            if !app.config.trusted_shell_build_ids.is_empty() {
                let Some(build_id) = init.shell_build_id.as_ref() else {
                    document::log("ignored shell session without build id");
                    return;
                };
                if !app
                    .config
                    .trusted_shell_build_ids
                    .iter()
                    .any(|id| id == build_id)
                {
                    document::log(format!(
                        "ignored shell session with untrusted build id: {build_id}"
                    ));
                    return;
                }
            }

            let ports = event.ports();
            if ports.length() == 0 {
                document::log("vault session init had no transferred MessagePort");
                return;
            }

            let port = match ports.get(0).dyn_into::<MessagePort>() {
                Ok(port) => port,
                Err(_) => {
                    document::log("transferred value was not a MessagePort");
                    return;
                }
            };

            let session = schema::SessionContext {
                kind: session_kind,
                client_origin: origin,
                client_name: init.client_name,
                shell_build_id: init.shell_build_id,
                shell_instance_nonce: init.shell_instance_nonce,
            };

            attach_port(app, session, port);
        }
    });

    window.add_event_listener_with_callback("message", closure.as_ref().unchecked_ref())?;
    closure.forget();
    Ok(())
}

#[cfg(target_arch = "wasm32")]
fn attach_port(app: Rc<VaultApp>, session: schema::SessionContext, port: MessagePort) {
    let ready = schema::SessionReady {
        kind: "weeb3SecureVaultReady".to_string(),
        protocol: schema::VAULT_PROTOCOL_VERSION,
        vault_origin: app.config.vault_origin.clone(),
        session_kind: session.kind.clone(),
        shell_build_id: session.shell_build_id.clone(),
    };

    if let Ok(value) = serde_wasm_bindgen::to_value(&ready) {
        let _ = port.post_message(&value);
    }

    let session = Rc::new(session);
    let closure = Closure::<dyn FnMut(MessageEvent)>::new({
        let app = app.clone();
        let port = port.clone();
        let session = session.clone();
        move |event: MessageEvent| {
            let app = app.clone();
            let port = port.clone();
            let session = session.clone();
            let data = event.data();

            spawn_local(async move {
                let response = match serde_wasm_bindgen::from_value::<schema::VaultRequest>(data) {
                    Ok(request) => messaging::dispatch(&app, &session, request).await,
                    Err(e) => schema::VaultResponse::InternalError {
                        request_id: "".to_string(),
                        message: format!("invalid vault request: {e}"),
                    },
                };
                post_response(&port, &response);
            });
        }
    });

    port.set_onmessage(Some(closure.as_ref().unchecked_ref()));
    closure.forget();
    port.start();
    document::log(format!(
        "accepted official shell vault session from {} ({:?})",
        session.client_origin, session.kind
    ));
}

#[cfg(target_arch = "wasm32")]
fn post_response(port: &MessagePort, response: &schema::VaultResponse) {
    match serde_wasm_bindgen::to_value(response) {
        Ok(value) => {
            let _ = port.post_message(&value);
        }
        Err(e) => {
            let fallback = schema::VaultResponse::InternalError {
                request_id: "".to_string(),
                message: format!("failed to serialize vault response: {e}"),
            };
            if let Ok(value) = serde_wasm_bindgen::to_value(&fallback) {
                let _ = port.post_message(&value);
            }
        }
    }
}
