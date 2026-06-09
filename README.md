# weeb-3-secure

`weeb-3-secure` is a Rust/WASM vault for the public `weeb-3` GitHub Pages app.

Deployment:

```text
https://weeb-3-secure.github.io/vault/
```

It stores private batch/feed keys and postage bucket counters in the `weeb-3-secure.github.io` IndexedDB origin. Batch keys, batch ids, and postage counters are separated by wallet and Swarm network id, so testnet and mainnet use different batch owners and counters. It does not buy batches, push chunks, retrieve chunks, or talk to chain RPC. Those operations stay in `weeb-3`.

## Security Model

Vault records are scoped by the wallet address recovered from the wallet authorization signature. Batch records are additionally scoped by Swarm network id. A signature from wallet `X` for network `10` only unlocks testnet batch keys and counters for wallet `X`; mainnet needs a separate authorization and uses separate batch material.

Older unscoped batch records are not reused as network-scoped records. After upgrading, each network should prepare or migrate its own batch owner and commit its own batch id.

The wallet confirmation message names:

```text
client origin receiving permission
vault origin holding private keys
allowed vault functions
allowed feed topics
Swarm network id
temp-auth public key
expiry
```

Keys are wallet-scoped, not origin-scoped. A second origin can reuse the same wallet's vault keys only after the user signs a separate authorization for that origin.

The vault stores:

```text
network-scoped batch_owner_key
network-scoped batch_id
network-scoped batch_bucket_limit
batch validity metadata
feed_owner_key
network-scoped postage bucket counters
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

The browser test covers IndexedDB-backed batch setup, stamping, stamp reset, concurrent cached stamping, SOC creation, and `weeb-3`-style SOC validation.

## Function Test

```js
import init, { runWeeb3SecureVaultFunctionTest } from "/vault/weeb3_secure_vault.js";

await init();
console.log(await runWeeb3SecureVaultFunctionTest());
```

The function test uses a random test wallet namespace, prepares separate testnet and mainnet batch owners, commits fake batches, verifies separate counters and reset behavior, and checks a vault-signed SOC against the same validation rule as `weeb-3`'s `valid_soc`.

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
  networkId: 10, // 10 testnet, 1 mainnet
  allowedTopics: ["*"],
  ttlMs: 6 * 60 * 60 * 1000,
});
```

Temp-auth grants that include batch, stamp, SOC, migration, or batch-state permissions must include a nonzero `networkId`.

## Batch Flow

```js
const prepared = await vault.prepareBatchPurchase({
  networkId: 10,
  depth: 18,
  validityDays: 30,
});

const purchased = await weeb3BuyPostageBatch({
  ownerAddressHex: prepared.batchOwnerAddressHex,
  depth: prepared.depth,
  validityDays: prepared.validityDays,
});

await vault.commitBatchPurchase({
  networkId: 10,
  batchIdHex: purchased.batchIdHex,
  batchBucketLimit: purchased.batchBucketLimit,
  batchDepth: prepared.depth,
  batchValidUntilMs: purchased.validUntilMs,
});
```

## Stamping Flow

```js
const signed = await vault.stampChunk({
  networkId: 10,
  chunkAddress: chunkAddressBytes,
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

For high-rate uploads, `weeb-3` may keep a bounded window of individual `stampChunk` requests in flight. Each request must still carry its own temp-auth proof and each response must be handled independently:

```js
const stampConcurrency = 32;
const pending = new Set();

for (const work of uploadChunks) {
  const task = (async () => {
    for (;;) {
      const candidate = rerandomizableChunk(work);
      const signed = await vault.stampChunk({
        appId: location.origin,
        networkId: 10,
        chunkAddress: candidate.address,
      });
      if (!signed.bucketFull) {
        await weeb3PushChunk({
          chunk: candidate.bytes,
          stampHex: signed.stampHex,
        });
        return candidate.reference;
      }
    }
  })();

  pending.add(task);
  task.finally(() => pending.delete(task));
  if (pending.size >= stampConcurrency) {
    await Promise.race(pending);
  }
}

await Promise.all(pending);
```

Use `Uint8Array` chunk addresses when possible to avoid per-stamp hex conversion. If a stamp response has `bucketFull: true`, rerandomize only that chunk and retry it; do not reset the whole upload.

The vault keeps stamp responses individual. Internally it may cache the current wallet-scoped batch signer for the loaded page session, and clears that cache after batch commit or key migration. This does not export keys, skip temp-auth, or create a public `bumpBucket` capability.

Do not call `resetStamp`, `commitBatchPurchase`, or `putMigratedSecrets` while upload stamp requests are in flight. Reset is an upload-level operation for intentionally reusing the current batch from index zero; commit and migration change the cached batch signer.

Reset the authorized wallet's current batch counters with:

```js
await vault.resetStamp({
  appId: location.origin,
  networkId: 10,
});
```

## Feed Update Flow

```js
const signed = await vault.createFeedUpdateSocWithStamp({
  networkId: 10,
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
