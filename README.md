# weeb-3-secure

`weeb-3-secure` is a Rust/WASM vault for the public `weeb-3` GitHub Pages app.

Deployment:

```text
https://weeb-3-secure.github.io/vault/
```

It stores private batch/feed keys and postage bucket counters in the `weeb-3-secure.github.io` IndexedDB origin. It does not buy batches, push chunks, retrieve chunks, or talk to chain RPC. Those operations stay in `weeb-3`.

## Security Model

Vault records are scoped by the wallet address recovered from the wallet authorization signature. A signature from wallet `X` only unlocks keys and counters stored under wallet `X`.

The wallet confirmation message names:

```text
client origin receiving permission
vault origin holding private keys
allowed vault functions
allowed feed topics
temp-auth public key
expiry
```

Keys are wallet-scoped, not origin-scoped. A second origin can reuse the same wallet's vault keys only after the user signs a separate authorization for that origin.

The vault stores:

```text
batch_owner_key
batch_id
batch_bucket_limit
batch validity metadata
feed_owner_key
postage bucket counters
temp-auth grants
```

The vault never exports:

```text
batch_owner_key
feed_owner_key
generic signDigest/signMessage operations
Swarm push/retrieve capability
on-chain purchase capability
```

The shell receives only public state and signed outputs:

```text
batch owner address
batch id and validity metadata
feed owner address
postage stamp bytes
feed update SOC chunk bytes
SOC address
```

Keep the vault client, `MessagePort`, and memory-only temp-auth signer in private shell module scope. Do not expose them on `window`, iframe globals, dApp bridges, or service-worker-routed APIs.

## Build

```bash
./build.sh
```

Equivalent:

```bash
RUSTFLAGS='--cfg getrandom_backend="wasm_js"' \
  wasm-pack build --target web --out-dir static --out-name weeb3_secure_vault
```

GitHub Pages needs only:

```text
static/index.html
static/weeb3_secure_vault.js
static/weeb3_secure_vault_bg.wasm
```

The Haxe release helper copies those files into `docs/` and removes stale non-service files:

```bash
clear && haxe -main Enter --interp
```

CI is in `.github/workflows/plain.yml`. It checks Rust formatting, Haxe, the JS example, clippy, host tests, browser tests, `cargo build`, and `wasm-pack`.

## Tests

```bash
cargo test

RUSTFLAGS='--cfg getrandom_backend="wasm_js"' \
  wasm-pack test --headless --firefox
```

The browser test covers IndexedDB-backed batch setup, stamping, stamp reset, SOC creation, and `weeb-3`-style SOC validation.

## Function Test

```js
import init, { runWeeb3SecureVaultFunctionTest } from "/vault/weeb3_secure_vault.js";

await init();
console.log(await runWeeb3SecureVaultFunctionTest());
```

The function test uses a random test wallet namespace, commits a fake batch, stamps twice, resets counters, stamps again, and checks a vault-signed SOC against the same validation rule as `weeb-3`'s `valid_soc`.

## Minimal Shell Setup

```js
import init, { Weeb3SecureVaultClient } from "/vault/weeb3_secure_vault.js";

await init();

const vaultUrl = new URL("https://weeb-3-secure.github.io/vault/");
vaultUrl.searchParams.append("allow", location.origin);

const vault = await Weeb3SecureVaultClient.connect({
  vaultUrl: vaultUrl.href,
  targetOrigin: "https://weeb-3-secure.github.io",
  clientName: `weeb-3-shell:${location.origin}`,
  shellBuildId: "weeb-3-main-2026-05-09",
  shellInstanceNonce: crypto.randomUUID(),
});

await vault.authorizeTempAuth({
  appId: location.origin,
  allowedTopics: ["*"],
  ttlMs: 6 * 60 * 60 * 1000,
});
```

## Batch Flow

```js
const prepared = await vault.prepareBatchPurchase({
  depth: 18,
  validityDays: 30,
});

const purchased = await weeb3BuyPostageBatch({
  ownerAddressHex: prepared.batchOwnerAddressHex,
  depth: prepared.depth,
  validityDays: prepared.validityDays,
});

await vault.commitBatchPurchase({
  batchIdHex: purchased.batchIdHex,
  batchBucketLimit: purchased.batchBucketLimit,
  batchDepth: prepared.depth,
  batchValidUntilMs: purchased.validUntilMs,
});
```

## Stamping Flow

```js
const signed = await vault.stampChunk({
  chunkAddress: chunkAddressHexOrBytes,
});

if (signed.bucketFull) {
  throw new Error("batch bucket full");
}

await weeb3PushChunk({
  chunk: chunkBytes,
  stampHex: signed.stampHex,
});
```

There is no `bumpBucket` RPC or wasm-bindgen export. Bucket counters are reserved only inside stamping operations.

Reset the authorized wallet's current batch counters with:

```js
await vault.resetStamp({
  appId: location.origin,
});
```

## Feed Update Flow

```js
const signed = await vault.createFeedUpdateSocWithStamp({
  topic: "oneplusone-app:links:v1",
  feedIndex: indexUp,
  wrappedContent: socWrappedContentBytes,
});

if (signed.bucketFull) {
  throw new Error("batch bucket full");
}

await weeb3PushChunk({
  chunkHex: signed.socChunkHex,
  stampHex: signed.stampHex,
});
```

Retrieval does not use `weeb-3-secure`; `weeb-3` keeps using the public feed owner address.

## RPC Surface

Direct wasm-bindgen exports:

```text
startWeeb3SecureVaultFromPage
start_weeb3_secure_vault
Weeb3SecureVaultClient
runWeeb3SecureVaultFunctionTest
```

Public requests:

```text
ping
getBatchState
```

Temp-auth requests:

```text
authorizeTempAuth
revokeTempAuth
checkBatchState
prepareBatchPurchase
commitBatchPurchase
ensureFeedOwner
loadFeedOwner
stampChunk
resetStamp
createFeedUpdateSocWithStamp
putMigratedSecrets
```

Permissions:

```text
batchOwner
stampChunk
resetStamp
socSign
feedOwner
migrateSecrets
checkBatch
```

See `examples/tempauth_full_flow.js` for the shell bridge shape.
