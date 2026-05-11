#[cfg(target_arch = "wasm32")]
use wasm_bindgen_test::*;

#[cfg(target_arch = "wasm32")]
wasm_bindgen_test_configure!(run_in_browser);

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen_test(async)]
async fn reset_stamp_and_soc_function_test() {
    let report = weeb3_secure_vault::run_function_test_report()
        .await
        .expect("vault function test should pass");

    assert_eq!(
        report.get("ok").and_then(|value| value.as_bool()),
        Some(true)
    );
    assert_eq!(
        report
            .pointer("/stampReset/postResetIndex")
            .and_then(|value| value.as_u64()),
        Some(0)
    );
    assert_eq!(
        report
            .pointer("/soc/validByWeeb3Rule")
            .and_then(|value| value.as_bool()),
        Some(true)
    );
}
