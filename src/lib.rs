#![cfg(target_arch = "wasm32")]

mod auth;
mod chunk;
mod dom;
pub mod errors;
pub mod ops;
mod rpc;
pub mod storage;
pub mod types;

pub use auth::TempAuthSigner;
pub use storage::VaultStorage;
pub use types::*;

use crate::storage::VaultStorage as Storage;
use crate::types as vault_types;
use std::cell::RefCell;
use std::collections::{HashSet, VecDeque};
use std::rc::Rc;
use wasm_bindgen::JsCast;
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::spawn_local;
use web_sys::{MessageEvent, MessagePort};

const TEMP_AUTH_REPLAY_CACHE_LIMIT: usize = 4096;

#[derive(Default)]
struct TempAuthReplayCache {
    order: VecDeque<String>,
    seen: HashSet<String>,
}

pub struct VaultApp {
    pub config: vault_types::VaultConfig,
    pub storage: Rc<Storage>,
    temp_auth_replay_cache: RefCell<TempAuthReplayCache>,
}

impl VaultApp {
    pub fn remember_temp_auth_request(
        &self,
        public_key_hex: &str,
        request_id: &str,
    ) -> Result<(), crate::errors::VaultError> {
        let public_key_hex = crate::auth::normalize_public_key_hex(public_key_hex)?;
        let key = format!("{public_key_hex}:{request_id}");
        let mut cache = self.temp_auth_replay_cache.borrow_mut();
        if cache.seen.contains(&key) {
            return Err(crate::errors::VaultError::denied(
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
}

#[wasm_bindgen]
pub async fn start_weeb3_secure_vault(config: JsValue) -> Result<(), JsValue> {
    let config: vault_types::VaultConfig = if config.is_null() || config.is_undefined() {
        vault_types::VaultConfig::default()
    } else {
        serde_wasm_bindgen::from_value(config)
            .map_err(|e| JsValue::from_str(&format!("invalid vault config: {e}")))?
    };

    let storage = Storage::open()
        .await
        .map_err(|e| JsValue::from_str(&format!("vault storage failed: {e}")))?;

    let app = Rc::new(VaultApp {
        config,
        storage: Rc::new(storage),
        temp_auth_replay_cache: RefCell::new(TempAuthReplayCache::default()),
    });
    install_message_listener(app)?;
    dom::log("weeb-3-secure Rust/WASM vault ready");
    Ok(())
}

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
                dom::log(format!(
                    "ignored vault session from untrusted origin: {origin}"
                ));
                return;
            }

            let init: vault_types::SessionInit = match serde_wasm_bindgen::from_value(event.data())
            {
                Ok(value) => value,
                Err(_) => return,
            };

            if init.kind != "weeb3SecureVaultInit"
                || init.protocol != vault_types::VAULT_PROTOCOL_VERSION
            {
                dom::log("ignored incompatible vault session init");
                return;
            }

            let session_kind = init
                .session_kind
                .clone()
                .unwrap_or(vault_types::SessionKind::OfficialShell);
            if !matches!(session_kind, vault_types::SessionKind::OfficialShell) {
                // Privileged functions require official shell + temp-auth. DApp sessions should go through the shell API.
                dom::log("ignored non-shell vault session init");
                return;
            }

            if !app.config.trusted_shell_build_ids.is_empty() {
                let Some(build_id) = init.shell_build_id.as_ref() else {
                    dom::log("ignored shell session without build id");
                    return;
                };
                if !app
                    .config
                    .trusted_shell_build_ids
                    .iter()
                    .any(|id| id == build_id)
                {
                    dom::log(format!(
                        "ignored shell session with untrusted build id: {build_id}"
                    ));
                    return;
                }
            }

            let ports = event.ports();
            if ports.length() == 0 {
                dom::log("vault session init had no transferred MessagePort");
                return;
            }

            let port = match ports.get(0).dyn_into::<MessagePort>() {
                Ok(port) => port,
                Err(_) => {
                    dom::log("transferred value was not a MessagePort");
                    return;
                }
            };

            let session = vault_types::SessionContext {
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

fn attach_port(app: Rc<VaultApp>, session: vault_types::SessionContext, port: MessagePort) {
    let ready = vault_types::SessionReady {
        kind: "weeb3SecureVaultReady".to_string(),
        protocol: vault_types::VAULT_PROTOCOL_VERSION,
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
                let response =
                    match serde_wasm_bindgen::from_value::<vault_types::VaultRequest>(data) {
                        Ok(request) => rpc::dispatch(&app, &session, request).await,
                        Err(e) => vault_types::VaultResponse::InternalError {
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
    dom::log(format!(
        "accepted official shell vault session from {} ({:?})",
        session.client_origin, session.kind
    ));
}

fn post_response(port: &MessagePort, response: &vault_types::VaultResponse) {
    match serde_wasm_bindgen::to_value(response) {
        Ok(value) => {
            let _ = port.post_message(&value);
        }
        Err(e) => {
            let fallback = vault_types::VaultResponse::InternalError {
                request_id: "".to_string(),
                message: format!("failed to serialize vault response: {e}"),
            };
            if let Ok(value) = serde_wasm_bindgen::to_value(&fallback) {
                let _ = port.post_message(&value);
            }
        }
    }
}
