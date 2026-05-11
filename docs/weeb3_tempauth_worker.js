// Dedicated Worker used by the official lat-murmeldjur.github.io/weeb-3 shell.
// The temp-auth private key exists only inside this worker's Rust/WASM instance.
// Do not expose this worker or its message API to dApp code.

import init, { TempAuthSigner } from "./weeb3_secure_vault.js";

let initPromise = null;
let signer = null;

async function ensureSigner() {
  if (!initPromise) initPromise = init();
  await initPromise;
  if (!signer) signer = new TempAuthSigner();
  return signer;
}

self.onmessage = async (event) => {
  const { id, op, payload } = event.data || {};
  try {
    if (op === "publicKeyHex") {
      const s = await ensureSigner();
      self.postMessage({ id, ok: true, result: s.publicKeyHex() });
      return;
    }
    if (op === "signUtf8") {
      const s = await ensureSigner();
      self.postMessage({ id, ok: true, result: s.signUtf8(String(payload?.message || "")) });
      return;
    }
    if (op === "forget") {
      if (signer) signer.forget();
      signer = null;
      self.postMessage({ id, ok: true, result: true });
      return;
    }
    throw new Error(`unknown temp-auth worker op: ${op}`);
  } catch (error) {
    self.postMessage({ id, ok: false, error: error?.message || String(error) });
  }
};
