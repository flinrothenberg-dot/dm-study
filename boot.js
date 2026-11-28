(function () {
  "use strict";
  const KEY_STORAGE = "dm_vault_rawkey_v1";
  const CACHE_BINS = {};
  const ASSET_URLS = {};
  const INFLIGHT = {};
  let manifestData = null;
  let activeKey = null;

  function b64ToBytes(b64) {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function bytesToB64(bytes) {
    const CHUNK = 0x8000;
    let parts = [];
    for (let i = 0; i < bytes.length; i += CHUNK) {
      parts.push(String.fromCharCode.apply(null, bytes.subarray(i, i + CHUNK)));
    }
    return btoa(parts.join(""));
  }

  async function deriveAesKeyFromPassword(password, saltBytes, iter) {
    const enc = new TextEncoder().encode(password);
    const baseKey = await crypto.subtle.importKey("raw", enc, "PBKDF2", false, ["deriveKey"]);
    return crypto.subtle.deriveKey(
      { name: "PBKDF2", salt: saltBytes, iterations: iter, hash: "SHA-256" },
      baseKey,
      { name: "AES-GCM", length: 256 },
      true,
      ["decrypt"]
    );
  }

  async function fetchWithRetry(url, retries) {
    let lastErr;
    for (let i = 0; i <= retries; i++) {
      try {
        const resp = await fetch(url);
        if (!resp.ok) throw new Error("HTTP " + resp.status);
        return await resp.arrayBuffer();
      } catch (err) {
        lastErr = err;
        if (i < retries) await new Promise(r => setTimeout(r, 400 * (i + 1)));
      }
    }
    throw lastErr;
  }

  async function decryptBinary(url, key) {
    const raw = await fetchWithRetry(url, 2);
    const buf = new Uint8Array(raw);
    const iv = buf.slice(0, 12);
    const ct = buf.slice(12);
    return await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, ct);
  }

  function unpackArchive(buf, mime, useDataUrl) {
    const view = new DataView(buf);
    const u8 = new Uint8Array(buf);
    const dec = new TextDecoder("utf-8");
    let offset = 0;
    const count = view.getUint32(offset, true);
    offset += 4;
    for (let i = 0; i < count; i++) {
      const nameLen = view.getUint16(offset, true);
      offset += 2;
      const name = dec.decode(u8.subarray(offset, offset + nameLen));
      offset += nameLen;
      const dataLen = view.getUint32(offset, true);
      offset += 4;
      const slice = u8.slice(offset, offset + dataLen);
      offset += dataLen;
      if (useDataUrl) {
        ASSET_URLS[name] = "data:" + mime + ";base64," + bytesToB64(slice);
      } else {
        ASSET_URLS[name] = URL.createObjectURL(new Blob([slice], { type: mime }));
      }
    }
  }

  async function ensureAsset(relPath) {
    if (ASSET_URLS[relPath]) return ASSET_URLS[relPath];
    if (INFLIGHT[relPath]) return INFLIGHT[relPath];
    const meta = manifestData && manifestData.assets && manifestData.assets[relPath];
    if (!meta || !activeKey) return "";

    const task = (async () => {
      if (meta.file) {
        const plain = await decryptBinary(meta.file, activeKey);
        const url = URL.createObjectURL(new Blob([plain], { type: meta.mime }));
        ASSET_URLS[relPath] = url;
        return url;
      }
      if (meta.pack) {
        const isImg = meta.mime.indexOf("image/") === 0;
        if (!CACHE_BINS[meta.pack]) {
          CACHE_BINS[meta.pack] = decryptBinary(meta.pack, activeKey)
            .then(buf => unpackArchive(buf, meta.mime, isImg))
            .catch(err => {
              delete CACHE_BINS[meta.pack];
              throw err;
            });
        }
        await CACHE_BINS[meta.pack];
        return ASSET_URLS[relPath] || "";
      }
      return "";
    })();

    INFLIGHT[relPath] = task;
    try {
      return await task;
    } finally {
      delete INFLIGHT[relPath];
    }
  }

  async function launchWithKey(key) {
    activeKey = key;
    // Fetch & decrypt app code + compact 6-image HD pack (~650 KB) in parallel BEFORE painting UI!
    const [plainBuf, imgBuf] = await Promise.all([
      decryptBinary("enc/app_bundle.enc?v4", key),
      decryptBinary("enc/hd_images.enc?v4", key)
    ]);
    unpackArchive(imgBuf, "image/jpeg", true);
    CACHE_BINS["enc/hd_images.enc?v4"] = Promise.resolve();

    const payload = JSON.parse(new TextDecoder("utf-8").decode(plainBuf));

    window.__DM_IS_ENCRYPTED_STATIC = true;
    window.__DM_GET_CACHED_URL = (rel) => ASSET_URLS[rel] || "";
    window.__DM_ENSURE_ASSET = ensureAsset;
    window.__DM_LOCK_VAULT = () => {
      try { localStorage.removeItem(KEY_STORAGE); } catch {}
      window.location.reload();
    };

    const lockEl = document.getElementById("vaultLockScreen");
    if (lockEl) lockEl.remove();

    const root = document.getElementById("appRoot");
    root.innerHTML = payload.shellHtml;

    // Immediately replace static shell placeholder imgs with decrypted Data URLs BEFORE app.js paints
    root.querySelectorAll("img[data-enc-src]").forEach(img => {
      const rel = img.getAttribute("data-enc-src");
      if (rel && ASSET_URLS[rel]) img.src = ASSET_URLS[rel];
    });

    for (const sc of payload.scripts) {
      (0, eval)(sc.code);
    }
  }

  async function bootstrap() {
    const manifestPromise = fetch("enc/manifest.json?v4").then(r => r.json()).then(m => { manifestData = m; return m; });

    const form = document.getElementById("vaultUnlockForm");
    const input = document.getElementById("vaultPassInput");
    const errEl = document.getElementById("vaultErrorMsg");
    const btn = document.getElementById("vaultUnlockBtn");
    const rememberChk = document.getElementById("vaultRememberChk");

    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      const pw = (input.value || "").trim();
      if (!pw) return;
      errEl.classList.add("hidden");
      btn.disabled = true;
      btn.textContent = "⏳ 正在解密绘本与高清插画...";
      try {
        const man = manifestData || await manifestPromise;
        const key = await deriveAesKeyFromPassword(pw, b64ToBytes(man.salt), man.iter);
        await launchWithKey(key);
        if (rememberChk.checked) {
          const raw = new Uint8Array(await crypto.subtle.exportKey("raw", key));
          try { localStorage.setItem(KEY_STORAGE, bytesToB64(raw)); } catch {}
        }
      } catch {
        errEl.textContent = "访问密码不正确，请再试一次。";
        errEl.classList.remove("hidden");
        btn.disabled = false;
        btn.textContent = "🔓 解锁进入精读馆";
        input.select();
      }
    });

    await manifestPromise;

    try {
      const saved = localStorage.getItem(KEY_STORAGE);
      if (saved) {
        const raw = b64ToBytes(saved);
        const imported = await crypto.subtle.importKey("raw", raw, { name: "AES-GCM" }, true, ["decrypt"]);
        await launchWithKey(imported);
        return;
      }
    } catch {
      try { localStorage.removeItem(KEY_STORAGE); } catch {}
    }
  }

  bootstrap().catch(err => {
    const errEl = document.getElementById("vaultErrorMsg");
    if (errEl) {
      errEl.textContent = "网络波动导致加载失败，请刷新重试。";
      errEl.classList.remove("hidden");
    }
    console.error(err);
  });
})();
