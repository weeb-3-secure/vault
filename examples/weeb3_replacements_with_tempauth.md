# weeb-3 integration points

`weeb-3-secure` is used by `weeb-3` through the generated Rust/WASM `Weeb3SecureVaultClient`. The vault page starts with `startWeeb3SecureVaultFromPage()`, and shell code imports `Weeb3SecureVaultClient` from `weeb3_secure_vault.js`. Operations such as `stampChunk` are client methods that send MessagePort RPC requests; they are not raw signing exports.

## Shell setup

Keep the bridge private to official shell code:

```js
import {
  createWeeb3SecureBridge,
  installWeeb3SecureBridge,
  weeb3SecureVaultUrlForOrigin,
  weeb3PostPushChunkAdapter,
} from "./weeb-3-secure/examples/tempauth_full_flow.js";

const clientOrigin = location.origin;
const secure = await createWeeb3SecureBridge({
  clientOrigin,
  vaultUrl: weeb3SecureVaultUrlForOrigin(clientOrigin),
  appId: clientOrigin,
  manifestHash: null,
  purchaseBatchForOwner: ({ ownerAddressHex, depth, validityDays }) =>
    buyPostageBatchWithPayer({ ownerAddressHex, depth, validityDays }),
  pushChunk: weeb3PostPushChunkAdapter(weeb3),
});

installWeeb3SecureBridge(secure);
```

Do not expose `secure`, `secure.vault`, or the memory-only temp-auth signer to service-worker-routed dApp code.

The wallet prompt names `clientOrigin` as the origin receiving permission to call `weeb-3-secure` signing and key-management functions. The wallet that authorizes temp-auth is the wallet namespace. If wallet `X` authorizes the bridge, all batch/feed keys and bucket counters used through that bridge belong to wallet `X` only.

Keys are wallet-scoped, not origin-scoped. If `https://example.app` uses `weeb-3` as a package and wants to reuse wallet `X`'s vault keys, it should open the vault with `weeb3SecureVaultUrlForOrigin("https://example.app")` and the user must sign a separate authorization message for `https://example.app`.

If `weeb-3` Rust/WASM imports JS functions, use the shape in `examples/browser_imports.rs`. Those imports call narrow module exports from the official shell bridge; they are still not direct raw signer exports from `weeb-3-secure` WASM.

## Batch purchase

Current `weeb-3/src/interface.rs` creates a local stamp signer key, buys a batch for that address, then stores the private key in `weeb-3` persistence.

With the vault:

```js
await secure.ensureUploadBatch({
  depth: batchDepth,
  validityDays,
});
```

Internally this calls:

```text
weeb-3-secure.prepareBatchPurchase -> returns batchOwnerAddressHex
weeb-3.buyPostageBatchWithPayer    -> buys on-chain for that owner
weeb-3-secure.commitBatchPurchase  -> stores batch id and bucket limit
```

The private `batch_owner_key` stays in `weeb-3-secure`. `weeb-3` keeps doing the on-chain purchase.

## Chunk stamping

Current `weeb-3/src/upload.rs` signs stamps directly:

```rust
let (cstamp0, bucket_full) = stamp_chunk(
    batch_owner.clone(),
    batch_id.clone(),
    batch_bucket_limit,
    cha.clone(),
).await;
```

With the vault, `weeb-3` should compute the chunk and chunk address as before, then ask the shell bridge for a stamp:

```js
const stamped = await secure.stampChunkForUpload(chunkAddress);
if (stamped.bucketFull) {
  // Re-encrypt or wrap as SOC, then try the new chunk address.
}

await weeb3.postPushChunk(data, soc, chunkAddress, stamped.stamp);
```

The bucket counter is not exported. It is reserved inside `stampChunk` so the counter bump and stamp signature stay atomic.

## Feed owner

Current `weeb-3/src/upload.rs` loads or creates a private feed owner key:

```rust
let mut owner_bytes_0 = get_feed_owner_key().await;
if owner_bytes_0.len() == 0 {
    owner_bytes_0 = encrey();
    set_feed_owner_key(&owner_bytes_0).await;
}
```

With the vault, `weeb-3` asks only for the public owner address:

```js
const feedOwner = await secure.ensureFeedOwner();
const feedOwnerHex = feedOwner.feedOwnerAddressHex;
```

Use `feedOwnerHex` in feed manifest metadata and in the existing `seek_next_feed_update_index` / retrieval logic. The private `feed_owner_key` stays in `weeb-3-secure`.

## Feed update SOC

Current `weeb-3/src/upload.rs` creates and stamps the feed update SOC with local private keys:

```rust
let (soc_actual, soc_address) = make_soc(&soc_wrapped_content, owner_bytes_0, id_bytes).await;
let (cstamp0, _bucket_full) = stamp_chunk(
    batch_owner.clone(),
    batch_id.clone(),
    batch_bucket_limit,
    soc_address.clone(),
).await;
```

With the vault:

```js
const feedUpdate = await secure.createFeedUpdateSocWithStamp({
  topic,
  feedIndex: indexUp,
  wrappedContent: socWrappedContent,
});

if (!feedUpdate.bucketFull) {
  await weeb3.postPushChunk(
    feedUpdate.socChunk,
    true,
    feedUpdate.socAddress,
    feedUpdate.stamp,
  );
}
```

`weeb-3` still computes or retrieves `indexUp`; `weeb-3-secure` only signs the SOC and postage stamp.

## Retrieval

Retrieval does not need `weeb-3-secure`. `weeb-3` can keep using its current feed seek and chunk retrieval code with the public feed owner address from the vault.
