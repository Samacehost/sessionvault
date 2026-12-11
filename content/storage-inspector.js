/**
 * SessionVault Storage Inspector & Scoped Restorer (Classic MV3 Isolated-World Script)
 * Inspects LocalStorage, SessionStorage, and IndexedDB metadata with strict origin isolation.
 * Never dumps raw values during metadata inspection; reads/restores ONLY authorized keys.
 */
(() => {
  'use strict';

  function computeEntropy(str) {
    if (!str) return 0;
    const freq = Object.create(null);
    const sample = str.slice(0, 512);
    for (let i = 0; i < sample.length; i++) {
      freq[sample[i]] = (freq[sample[i]] || 0) + 1;
    }
    let e = 0;
    const len = sample.length;
    for (const k in freq) {
      const p = freq[k] / len;
      e -= p * Math.log2(p);
    }
    return Number(e.toFixed(2));
  }

  function decodeB64Url(seg) {
    try {
      const padded = seg.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(seg.length / 4) * 4, '=');
      return atob(padded);
    } catch {
      return null;
    }
  }

  function parseJwtMeta(raw) {
    if (typeof raw !== 'string') return null;
    const trimmed = raw.trim().replace(/^Bearer\s+/i, '');
    const parts = trimmed.split('.');
    if (parts.length !== 3 || !parts.every((p) => /^[A-Za-z0-9_-]{2,}$/.test(p))) return null;
    try {
      const header = JSON.parse(decodeB64Url(parts[0]) || '');
      const payload = JSON.parse(decodeB64Url(parts[1]) || '');
      if (!header || !payload || (!header.alg && !header.typ)) return null;
      const nowSec = Math.floor(Date.now() / 1000);
      const exp = typeof payload.exp === 'number' ? payload.exp : null;
      return {
        isJwt: true,
        alg: typeof header.alg === 'string' ? header.alg : 'unknown',
        typ: typeof header.typ === 'string' ? header.typ : 'JWT',
        hasExpiration: exp !== null,
        exp,
        iat: typeof payload.iat === 'number' ? payload.iat : null,
        isExpired: exp !== null ? exp <= nowSec : false,
        ttlSeconds: exp !== null ? Math.max(0, exp - nowSec) : null,
        claimKeys: Object.keys(payload).slice(0, 20),
      };
    } catch {
      return null;
    }
  }

  function findNestedJwt(obj, depth = 0) {
    if (depth > 3 || !obj || typeof obj !== 'object') return null;
    for (const key of Object.keys(obj)) {
      const v = obj[key];
      if (typeof v === 'string') {
        const jwt = parseJwtMeta(v);
        if (jwt) return jwt;
      } else if (v && typeof v === 'object') {
        const nested = findNestedJwt(v, depth + 1);
        if (nested) return nested;
      }
    }
    return null;
  }

  function summarizeStorageArea(storageObj) {
    if (!storageObj) return { available: false, totalKeys: 0, entries: [] };
    try {
      const entries = [];
      const len = storageObj.length;
      const cap = Math.min(len, 200);
      for (let i = 0; i < cap; i++) {
        const key = storageObj.key(i);
        if (!key) continue;
        const val = storageObj.getItem(key) || '';
        const jwt = parseJwtMeta(val);
        let shape = 'opaque';
        let jsonKeys = [];
        let nestedJwt = jwt;

        if (jwt) {
          shape = 'jwt';
        } else if (val.startsWith('{') || val.startsWith('[')) {
          try {
            const parsed = JSON.parse(val);
            shape = 'json_object';
            if (parsed && typeof parsed === 'object') {
              jsonKeys = Object.keys(parsed).slice(0, 20);
              nestedJwt = findNestedJwt(parsed);
            }
          } catch {
            shape = 'opaque';
          }
        } else if (val.length >= 24 && computeEntropy(val) >= 3.2) {
          shape = 'high_entropy_token';
        }

        entries.push({
          key,
          structure: {
            length: val.length,
            entropy: computeEntropy(val),
            shape,
            jsonKeys,
            jwt: nestedJwt,
          },
        });
      }
      return { available: true, totalKeys: len, entries };
    } catch {
      return { available: false, totalKeys: 0, entries: [] };
    }
  }

  async function inspectIndexedDbMetadata() {
    if (!window.indexedDB || typeof window.indexedDB.databases !== 'function') {
      return { available: false, databases: [] };
    }
    try {
      const dbs = await window.indexedDB.databases();
      const results = [];
      for (const dbInfo of (dbs || []).slice(0, 12)) {
        if (!dbInfo?.name) continue;
        // Open without upgrading version (omit version to safely read store names)
        const storeNames = await new Promise((resolve) => {
          let settled = false;
          try {
            const req = window.indexedDB.open(dbInfo.name);
            req.onsuccess = () => {
              if (settled) return;
              settled = true;
              const db = req.result;
              const names = Array.from(db.objectStoreNames || []);
              db.close();
              resolve(names);
            };
            req.onerror = () => {
              if (!settled) { settled = true; resolve([]); }
            };
            req.onupgradeneeded = () => {
              // Abort immediately if DB didn't exist to avoid side effects
              req.transaction?.abort();
              if (!settled) { settled = true; resolve([]); }
            };
            setTimeout(() => {
              if (!settled) { settled = true; resolve([]); }
            }, 400);
          } catch {
            resolve([]);
          }
        });
        results.push({
          name: dbInfo.name,
          version: dbInfo.version || null,
          objectStores: storeNames,
        });
      }
      return { available: true, databases: results };
    } catch {
      return { available: false, databases: [] };
    }
  }

  async function collectStorageMetadata(expectedOrigin) {
    const currentOrigin = window.location.origin.toLowerCase();
    if (expectedOrigin && currentOrigin !== expectedOrigin.toLowerCase()) {
      return { originMismatch: true, origin: currentOrigin };
    }
    const indexedDb = await inspectIndexedDbMetadata();
    return {
      origin: currentOrigin,
      localStorage: summarizeStorageArea(window.localStorage),
      sessionStorage: summarizeStorageArea(window.sessionStorage),
      indexedDb,
      inspectedAt: Date.now(),
    };
  }

  function captureAuthorizedStorage(expectedOrigin, localKeys = [], sessionKeys = []) {
    const currentOrigin = window.location.origin.toLowerCase();
    if (!expectedOrigin || currentOrigin !== expectedOrigin.toLowerCase()) {
      return { ok: false, error: 'Origin mismatch rejected during storage capture.' };
    }

    const localStorageItems = {};
    const sessionStorageItems = {};

    for (const k of localKeys) {
      if (typeof k === 'string') {
        const v = window.localStorage.getItem(k);
        if (v !== null) localStorageItems[k] = v;
      }
    }
    for (const k of sessionKeys) {
      if (typeof k === 'string') {
        const v = window.sessionStorage.getItem(k);
        if (v !== null) sessionStorageItems[k] = v;
      }
    }

    return {
      ok: true,
      origin: currentOrigin,
      localStorage: localStorageItems,
      sessionStorage: sessionStorageItems,
    };
  }

  function restoreAuthorizedStorage(expectedOrigin, payload) {
    const currentOrigin = window.location.origin.toLowerCase();
    if (!expectedOrigin || currentOrigin !== expectedOrigin.toLowerCase()) {
      return { ok: false, error: 'Origin mismatch rejected during storage restoration.' };
    }

    let restoredLocal = 0;
    let restoredSession = 0;

    if (payload?.localStorage && typeof payload.localStorage === 'object') {
      for (const [k, v] of Object.entries(payload.localStorage)) {
        if (typeof v === 'string') {
          window.localStorage.setItem(k, v);
          restoredLocal++;
        }
      }
    }

    if (payload?.sessionStorage && typeof payload.sessionStorage === 'object') {
      for (const [k, v] of Object.entries(payload.sessionStorage)) {
        if (typeof v === 'string') {
          window.sessionStorage.setItem(k, v);
          restoredSession++;
        }
      }
    }

    return {
      ok: true,
      origin: currentOrigin,
      restoredLocal,
      restoredSession,
    };
  }

  if (!globalThis.__SV_STORAGE_INSPECTOR_BOUND__) {
    globalThis.__SV_STORAGE_INSPECTOR_BOUND__ = true;
    chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
      if (!message?.action) return false;
      if (message.action === 'SV_INSPECT_STORAGE') {
        collectStorageMetadata(message.expectedOrigin).then(sendResponse);
        return true;
      }
      if (message.action === 'SV_CAPTURE_STORAGE') {
        sendResponse(captureAuthorizedStorage(message.expectedOrigin, message.localKeys, message.sessionKeys));
        return true;
      }
      if (message.action === 'SV_RESTORE_STORAGE') {
        sendResponse(restoreAuthorizedStorage(message.expectedOrigin, message.payload));
        return true;
      }
      return false;
    });
  }

  return collectStorageMetadata(window.location.origin);
})();

