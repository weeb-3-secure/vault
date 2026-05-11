export function createTempAuthWorker(workerUrl = "./weeb3_tempauth_worker.js") {
  const worker = new Worker(workerUrl, { type: "module" });
  let seq = 0;
  const pending = new Map();

  worker.onmessage = (event) => {
    const { id, ok, result, error } = event.data || {};
    const p = pending.get(id);
    if (!p) return;
    pending.delete(id);
    ok ? p.resolve(result) : p.reject(new Error(error || "temp-auth worker failed"));
  };

  function call(op, payload = {}) {
    const id = ++seq;
    worker.postMessage({ id, op, payload });
    return new Promise((resolve, reject) => pending.set(id, { resolve, reject }));
  }

  return {
    publicKeyHex: () => call("publicKeyHex"),
    signUtf8: (message) => call("signUtf8", { message }),
    forget: () => call("forget"),
    terminate: () => worker.terminate(),
  };
}

export class Weeb3SecureVaultClient {
  constructor({ port, vaultWindow, targetOrigin, tempAuthProvider = null, shellBuildId = null, shellInstanceNonce = null }) {
    this.port = port;
    this.vaultWindow = vaultWindow;
    this.targetOrigin = targetOrigin;
    this.tempAuthProvider = tempAuthProvider;
    this.shellBuildId = shellBuildId;
    this.shellInstanceNonce = shellInstanceNonce;
    this.pending = new Map();
    this.port.addEventListener("message", (event) => this.#onMessage(event));
    this.port.start();
  }

  static async connect({
    vaultUrl = "https://weeb-3-secure.github.io/vault.html",
    targetOrigin = new URL(vaultUrl).origin,
    clientName = "official-weeb-3-shell",
    shellBuildId = null,
    shellInstanceNonce = crypto.randomUUID(),
    popupName = "weeb3-secure-vault",
    tempAuthProvider = null,
  } = {}) {
    const vaultWindow = window.open(vaultUrl, popupName, "popup,width=580,height=780");
    if (!vaultWindow) throw new Error("Could not open weeb-3-secure popup. A user gesture may be required.");

    const initMessage = {
      kind: "weeb3SecureVaultInit",
      protocol: 1,
      clientName,
      sessionKind: "officialShell",
      shellBuildId,
      shellInstanceNonce,
    };

    let lastError = null;
    for (let i = 0; i < 30; i += 1) {
      const channel = new MessageChannel();
      const client = new Weeb3SecureVaultClient({
        port: channel.port1,
        vaultWindow,
        targetOrigin,
        tempAuthProvider,
        shellBuildId,
        shellInstanceNonce,
      });
      const ready = new Promise((resolve, reject) => {
        const timeout = setTimeout(() => reject(new Error("vault not ready yet")), 600);
        const onReady = (event) => {
          if (event.data?.kind === "weeb3SecureVaultReady" && event.data?.protocol === 1) {
            clearTimeout(timeout);
            client.port.removeEventListener("message", onReady);
            resolve(event.data);
          }
        };
        client.port.addEventListener("message", onReady);
      });
      vaultWindow.postMessage(initMessage, targetOrigin, [channel.port2]);
      try {
        client.ready = await ready;
        return client;
      } catch (error) {
        lastError = error;
        try { client.port.close(); } catch {}
        await sleep(250);
      }
    }

    throw new Error(lastError?.message || "weeb-3-secure vault did not become ready");
  }

  setTempAuthProvider(provider) { this.tempAuthProvider = provider; }

  #onMessage(event) {
    const message = event.data;
    const requestId = message?.requestId;
    if (!requestId || !this.pending.has(requestId)) return;
    const { resolve, reject } = this.pending.get(requestId);
    this.pending.delete(requestId);
    switch (message.status) {
      case "ok": resolve(message.result); break;
      case "notFound": resolve({ status: "notFound" }); break;
      case "denied": reject(new Error(`vault denied request: ${message.reason}`)); break;
      case "internalError":
      default: reject(new Error(message.message || "vault request failed"));
    }
  }

  rpc(op, message = {}) {
    const requestId = crypto.randomUUID();
    return new Promise((resolve, reject) => {
      this.pending.set(requestId, { resolve, reject });
      this.port.postMessage({ op, requestId, ...message });
    });
  }

  async authedRpc(op, { appId = "official-weeb-3-shell", manifestHash = null, payload = {}, message = {} } = {}) {
    const requestId = crypto.randomUUID();
    const auth = await this.#makeAuth({ op, requestId, appId, manifestHash, payload });
    return new Promise((resolve, reject) => {
      this.pending.set(requestId, { resolve, reject });
      this.port.postMessage({ op, requestId, appId, manifestHash, auth, ...message });
    });
  }

  async #makeAuth({ op, requestId, appId, manifestHash, payload }) {
    const provider = this.tempAuthProvider;
    if (!provider) throw new Error("No tempAuthProvider configured");
    const publicKeyHex = strip0x(await provider.publicKeyHex());
    const payloadHashHex = await sha256Hex(stableStringify(payload));
    const signed = {
      protocol: "weeb3-tempauth-request-v1",
      vaultOrigin: this.targetOrigin,
      clientOrigin: window.location.origin,
      requestId,
      op,
      appId,
      manifestHash,
      payloadHashHex,
      issuedAtMs: Date.now(),
    };
    const signedRequestJson = stableStringify(signed);
    const signatureHex = strip0x(await provider.signUtf8(signedRequestJson));
    return { publicKeyHex, signedRequestJson, signatureHex };
  }

  ping() { return this.rpc("ping"); }
  getBatchState() { return this.rpc("getBatchState"); }

  async authorizeTempAuth({
    appId = "official-weeb-3-shell",
    manifestHash = null,
    tempAuthProvider = this.tempAuthProvider,
    shellBuildId = this.shellBuildId,
    permissions = officialShellPermissions(),
    allowedTopics = ["*"],
    ttlMs = 6 * 60 * 60 * 1000,
  } = {}) {
    if (!tempAuthProvider) throw new Error("No tempAuthProvider configured");
    const tempAuthPublicKeyHex = strip0x(await tempAuthProvider.publicKeyHex());
    return this.rpc("authorizeTempAuth", {
      grant: {
        appId,
        manifestHash,
        tempAuthPublicKeyHex,
        shellBuildId,
        shellInstanceNonce: this.shellInstanceNonce,
        permissions,
        allowedTopics,
        ttlMs,
      },
    });
  }

  revokeTempAuth(publicKeyHex) { return this.rpc("revokeTempAuth", { publicKeyHex: strip0x(publicKeyHex) }); }
  getTempAuthGrant(publicKeyHex) { return this.rpc("getTempAuthGrant", { publicKeyHex: strip0x(publicKeyHex) }); }

  checkBatchState(opts = {}) {
    return this.authedRpc("checkBatchState", { ...identity(opts), payload: {} });
  }

  prepareBatchPurchase({ depth, validityDays, ...opts }) {
    const payload = { depth, validityDays };
    return this.authedRpc("prepareBatchPurchase", { ...identity(opts), payload, message: payload });
  }

  commitBatchPurchase({ batchIdHex, batchBucketLimit, batchDepth = null, batchValidUntilMs = null, ...opts }) {
    const message = { batchIdHex: strip0x(batchIdHex), batchBucketLimit, batchDepth, batchValidUntilMs };
    const payload = { batchIdHex: message.batchIdHex, batchBucketLimit, batchDepth, batchValidUntilMs };
    return this.authedRpc("commitBatchPurchase", { ...identity(opts), payload, message });
  }

  ensureFeedOwner(opts = {}) { return this.authedRpc("ensureFeedOwner", { ...identity(opts), payload: {} }); }
  loadFeedOwner(opts = {}) { return this.authedRpc("loadFeedOwner", { ...identity(opts), payload: {} }); }

  stampChunk({ chunkAddress, ...opts }) {
    const chunkAddressHex = hexFromBytesOrString(chunkAddress);
    const payload = { chunkAddressHex };
    return this.authedRpc("stampChunk", { ...identity(opts), payload, message: payload });
  }

  createFeedUpdateSocWithStamp({ topic, feedIndex, wrappedContent, ...opts }) {
    const message = { topic, feedIndex, wrappedContentB64: bytesToBase64(wrappedContent) };
    const payload = { topic, feedIndex, wrappedContentB64: message.wrappedContentB64 };
    return this.authedRpc("createFeedUpdateSocWithStamp", { ...identity(opts), payload, message });
  }

  putMigratedSecrets({ batchIdHex = null, batchOwnerKeyHex = null, batchBucketLimit = null, feedOwnerKeyHex = null, ...opts } = {}) {
    const message = {
      batchIdHex: batchIdHex ? strip0x(batchIdHex) : null,
      batchOwnerKeyHex: batchOwnerKeyHex ? strip0x(batchOwnerKeyHex) : null,
      batchBucketLimit,
      feedOwnerKeyHex: feedOwnerKeyHex ? strip0x(feedOwnerKeyHex) : null,
    };
    return this.authedRpc("putMigratedSecrets", { ...identity(opts), payload: message, message });
  }
}

export function officialShellPermissions() {
  return [
    "batchOwner",
    "stampChunk",
    "socSign",
    "feedOwner",
    "migrateSecrets",
    "checkBatch",
  ];
}

function identity(opts = {}) {
  return {
    appId: opts.appId || "official-weeb-3-shell",
    manifestHash: opts.manifestHash ?? null,
  };
}

function strip0x(value) {
  if (value === null || value === undefined) return value;
  value = String(value);
  return value.startsWith("0x") ? value.slice(2) : value;
}

function hexFromBytesOrString(value) {
  if (typeof value === "string") return strip0x(value);
  return bytesToHex(value);
}

function bytesToHex(bytes) {
  const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  return Array.from(u8, (b) => b.toString(16).padStart(2, "0")).join("");
}

function bytesToBase64(bytes) {
  const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let s = "";
  for (let i = 0; i < u8.length; i += 0x8000) {
    s += String.fromCharCode(...u8.subarray(i, i + 0x8000));
  }
  return btoa(s);
}

async function sha256Hex(text) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return bytesToHex(new Uint8Array(digest));
}

function stableStringify(value) {
  if (value === null || value === undefined) return "null";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") return Number.isFinite(value) ? String(value) : "null";
  if (typeof value === "string") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(stableStringify).join(",")}]`;
  const keys = Object.keys(value).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${stableStringify(value[k])}`).join(",")}}`;
}

function sleep(ms) { return new Promise((resolve) => setTimeout(resolve, ms)); }
