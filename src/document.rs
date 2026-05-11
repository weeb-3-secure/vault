use wasm_bindgen::JsValue;

pub fn log(message: impl AsRef<str>) {
    web_sys::console::log_1(&JsValue::from_str(message.as_ref()));
    set_status(message.as_ref());
}

pub fn set_status(message: &str) {
    if let Some(el) = web_sys::window()
        .and_then(|window| window.document())
        .and_then(|document| document.get_element_by_id("vault-status"))
    {
        el.set_text_content(Some(message));
    }
}

pub fn confirm(message: &str) -> bool {
    web_sys::window()
        .and_then(|w| w.confirm_with_message(message).ok())
        .unwrap_or(false)
}
