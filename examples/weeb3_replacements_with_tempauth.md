# weeb-3 integration

```js
import {
  createWeeb3SecureBridge,
  installWeeb3SecureBridge,
  weeb3PostPushChunkAdapter,
  weeb3SecureVaultUrlForOrigin,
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

```js
await secure.ensureUploadBatch({
  depth: batchDepth,
  validityDays,
});
```

```text
weeb-3-secure.prepareBatchPurchase -> returns batchOwnerAddressHex
weeb-3.buyPostageBatchWithPayer    -> buys on-chain for that owner
weeb-3-secure.commitBatchPurchase  -> stores batch id and bucket limit
```

```js
const stamped = await secure.stampChunkForUpload(chunkAddress);
if (!stamped.bucketFull) {
  await weeb3.postPushChunk(data, soc, chunkAddress, stamped.stamp);
}
```

```js
await secure.resetStampCounters();
```

```js
const feedOwner = await secure.ensureFeedOwner();
const feedOwnerHex = feedOwner.feedOwnerAddressHex;
```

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
