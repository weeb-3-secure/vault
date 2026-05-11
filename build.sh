#!/usr/bin/env bash
set -euo pipefail
RUSTFLAGS='--cfg getrandom_backend="wasm_js"' wasm-pack build --target web --out-dir static --out-name weeb3_secure_vault
