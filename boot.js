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
    let s = "";
    for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
    return btoa(s);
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

  async function decryptBinary(url, key) {
    const resp = await fetch(url);
    if (!resp.ok) throw new Error("HTTP " + resp.status);
    const buf = new Uint8Array(await resp.arrayBuffer());
    const iv = buf.slice(0, 12);
    const ct = buf.slice(12);
    return await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, ct);
  }

  function unpackArchive(buf, mime) {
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
      ASSET_URLS[name] = URL.createObjectURL(new Blob([slice], { type: mime }));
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
        if (!CACHE_BINS[meta.pack]) {
          CACHE_BINS[meta.pack] = decryptBinary(meta.pack, activeKey).then(buf => {
            unpackArchive(buf, meta.mime);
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

  function startBackgroundPreload() {
    if (!manifestData || !activeKey) return;
    // Prioritize all 6 HD illustrations and Chapter 1 audio first, then mindmap + word audio packs
    const priority = [
      "assets/hd/mindmap_hero.jpg",
      "assets/hd/ch1.jpg",
      "assets/hd/ch2.jpg",
      "assets/hd/ch3.jpg",
      "assets/hd/ch4.jpg",
      "assets/hd/ch5.jpg",
      "audio/ch1.mp3"
    ];
    Promise.all(priority.map(r => ensureAsset(r).catch(() => {}))).then(() => {
      ensureAsset("audio/mindmap/q1.mp3").catch(() => {});
      ["audio/words/a.mp3", "audio/words/e.mp3", "audio/words/m.mp3", "audio/words/s.mp3"].forEach((probe, idx) => {
        // Warm word packs lazily without blocking UI
        const sample = Object.keys(manifestData.assets).find(k => manifestData.assets[k].pack === "enc/words_" + idx + ".enc");
        if (sample) setTimeout(() => ensureAsset(sample).catch(() => {}), 300 + idx * 250);
      });
    });
  }

  async function launchWithKey(key) {
    activeKey = key;
    const plainBuf = await decryptBinary("enc/app_bundle.enc", key);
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

    // Warm HD images immediately before running app scripts
    startBackgroundPreload();

    // Execute decrypted scripts sequentially in global scope
    for (const sc of payload.scripts) {
      (0, eval)(sc.code);
    }
  }

  async function bootstrap() {
    const resp = await fetch("enc/manifest.json");
    manifestData = await resp.json();

    // Try auto-unlock from remembered device key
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
      btn.textContent = "⏳ 正在校验并解密精读馆...";
      try {
        const key = await deriveAesKeyFromPassword(pw, b64ToBytes(manifestData.salt), manifestData.iter);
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
  }

  bootstrap().catch(err => {
    const errEl = document.getElementById("vaultErrorMsg");
    if (errEl) {
      errEl.textContent = "加载加密资源失败，请刷新重试。";
      errEl.classList.remove("hidden");
    }
    console.error(err);
  });
})();
