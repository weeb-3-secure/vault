import init, { Weeb3SecureVaultClient } from "../static/weeb3_secure_vault.js";

const DEFAULT_VAULT_URL = "https://weeb-3-secure.github.io/vault/";

let activeBridge = null;

export async function createWeeb3SecureBridge({
  purchaseBatchForOwner,
  pushChunk,
  clientOrigin = currentOrigin(),
  vaultUrl = weeb3SecureVaultUrlForOrigin(clientOrigin),
  targetOrigin = new URL(vaultUrl).origin,
  clientName = `weeb-3-shell:${clientOrigin}`,
  shellBuildId = "weeb-3-main-2026-05-09",
  appId = clientOrigin,
  networkId = 10,
  manifestHash = null,
  allowedTopics = ["*"],
  ttlMs = 6 * 60 * 60 * 1000,
} = {}) {
  if (typeof purchaseBatchForOwner !== "function") {
    throw new TypeError("purchaseBatchForOwner must be the existing weeb-3 batch purchase function");
  }
  if (typeof pushChunk !== "function") {
    throw new TypeError("pushChunk must be the existing weeb-3 chunk push function");
  }

  await init();
  const vault = await Weeb3SecureVaultClient.connect({
    vaultUrl,
    targetOrigin,
    clientName,
    shellBuildId,
    shellInstanceNonce: crypto.randomUUID(),
  });

  await vault.authorizeTempAuth({
    appId,
    networkId,
    manifestHash,
    allowedTopics,
    ttlMs,
  });

  const bridge = {
    vault,
    authorization: {
      clientOrigin,
      vaultUrl,
      targetOrigin,
      appId,
      networkId,
      manifestHash,
      allowedTopics,
    },

    async close() {
      await vault.revokeTempAuth();
      vault.forgetTempAuth();
    },

    async getSecureState() {
      return vault.checkBatchState({ appId, networkId, manifestHash });
    },

    async ensureUploadBatch({ depth, validityDays }) {
      const state = await vault.checkBatchState({ appId, networkId, manifestHash });
      if (state.hasBatch && state.batchValidityStatus !== "expired") {
        return state;
      }

      const prepared = await vault.prepareBatchPurchase({
        appId,
        networkId,
        manifestHash,
        depth,
        validityDays,
      });

      const purchased = await purchaseBatchForOwner({
        ownerAddressHex: prepared.batchOwnerAddressHex,
        depth: prepared.depth,
        validityDays: prepared.validityDays,
      });

      return vault.commitBatchPurchase({
        appId,
        networkId,
        manifestHash,
        batchIdHex: purchased.batchIdHex,
        batchBucketLimit: purchased.batchBucketLimit,
        batchDepth: prepared.depth,
        batchValidUntilMs: purchased.validUntilMs,
      });
    },

    async stampChunkForUpload(chunkAddress) {
      const signed = await vault.stampChunk({ appId, networkId, manifestHash, chunkAddress });
      if (signed.bucketFull) {
        return { bucketFull: true, stamp: new Uint8Array(), signed };
      }
      return { bucketFull: false, stamp: hexToBytes(signed.stampHex), signed };
    },

    async resetStampCounters() {
      return vault.resetStamp({ appId, networkId, manifestHash });
    },

    async pushStampedChunk({ data, soc = false, chunkAddress }) {
      const stamped = await bridge.stampChunkForUpload(chunkAddress);
      if (stamped.bucketFull) {
        return false;
      }
      return pushChunk({
        data,
        soc,
        chunkAddress: bytesFromHexOrBytes(chunkAddress),
        stamp: stamped.stamp,
      });
    },

    async ensureFeedOwner() {
      return vault.ensureFeedOwner({ appId, networkId, manifestHash });
    },

    async createFeedUpdateSocWithStamp({ topic, feedIndex, wrappedContent }) {
      const signed = await vault.createFeedUpdateSocWithStamp({
        appId,
        networkId,
        manifestHash,
        topic,
        feedIndex,
        wrappedContent,
      });
      if (signed.bucketFull) {
        return { bucketFull: true, signed };
      }
      return {
        bucketFull: false,
        socChunk: hexToBytes(signed.socChunkHex),
        socAddress: hexToBytes(signed.socAddressHex),
        stamp: hexToBytes(signed.stampHex),
        signed,
      };
    },

    async pushFeedUpdateSoc({ topic, feedIndex, wrappedContent }) {
      const feedUpdate = await bridge.createFeedUpdateSocWithStamp({
        topic,
        feedIndex,
        wrappedContent,
      });
      if (feedUpdate.bucketFull) {
        return false;
      }
      return pushChunk({
        data: feedUpdate.socChunk,
        soc: true,
        chunkAddress: feedUpdate.socAddress,
        stamp: feedUpdate.stamp,
      });
    },
  };

  return bridge;
}

export function installWeeb3SecureBridge(bridge) {
  activeBridge = bridge;
}

export function weeb3SecureVaultUrlForOrigin(
  clientOrigin = currentOrigin(),
  baseVaultUrl = DEFAULT_VAULT_URL,
) {
  const url = new URL(baseVaultUrl);
  url.searchParams.append("allow", clientOrigin);
  return url.href;
}

export async function secureEnsureUploadBatch(depth, validityDays) {
  return requireActiveBridge().ensureUploadBatch({ depth, validityDays });
}

export async function secureStampChunk(chunkAddress) {
  return (await requireActiveBridge().stampChunkForUpload(chunkAddress)).signed;
}

export async function secureResetStamp() {
  return requireActiveBridge().resetStampCounters();
}

export async function secureEnsureFeedOwner() {
  return requireActiveBridge().ensureFeedOwner();
}

export async function secureCreateFeedUpdateSocWithStamp(topic, feedIndex, wrappedContent) {
  return (await requireActiveBridge().createFeedUpdateSocWithStamp({
    topic,
    feedIndex,
    wrappedContent,
  })).signed;
}

export function weeb3PostPushChunkAdapter(weeb3) {
  return ({ data, soc, chunkAddress, stamp }) =>
    weeb3.postPushChunk(data, soc, chunkAddress, stamp);
}

function requireActiveBridge() {
  if (!activeBridge) {
    throw new Error("weeb-3-secure bridge has not been installed in the official shell");
  }
  return activeBridge;
}

function currentOrigin() {
  if (typeof location === "undefined" || !location.origin) {
    throw new Error("clientOrigin is required outside a browser page");
  }
  return location.origin;
}

function bytesFromHexOrBytes(value) {
  if (typeof value === "string") return hexToBytes(value);
  return value instanceof Uint8Array ? value : new Uint8Array(value);
}

function hexToBytes(hex) {
  const clean = String(hex || "").replace(/^0x/, "");
  const bytes = new Uint8Array(clean.length / 2);
  for (let i = 0; i < bytes.length; i += 1) {
    bytes[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}
