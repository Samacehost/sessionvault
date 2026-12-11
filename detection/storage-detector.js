/**
 * Browser Storage Authentication Analyzer
 * Evaluates sanitized metadata from LocalStorage, SessionStorage, and IndexedDB
 * while respecting origin isolation and avoiding indiscriminate extraction.
 */

import { AUTH_INDEXEDDB_NAME_PATTERNS, AUTH_STORAGE_KEY_PATTERNS } from '../shared/constants.js';
import { isSameOrigin } from '../shared/origin-utils.js';

/**
 * Analyze storage snapshot metadata returned by content/storage-inspector.js.
 * Zero raw secret values are included in metadata records.
 *
 * @param {object|null} storageMetadata
 * @param {string} targetOrigin
 * @returns {object}
 */
export function analyzeStorage(storageMetadata, targetOrigin) {
  if (!storageMetadata) {
    return {
      inspected: false,
      reason: 'No active page context available for origin to inspect DOM storage.',
      localStorage: { available: false, totalKeys: 0, authEntries: [] },
      sessionStorage: { available: false, totalKeys: 0, authEntries: [] },
      indexedDb: { available: false, databases: [], authDatabases: [] },
      detectedMechanisms: [],
    };
  }

  if (storageMetadata.origin && !isSameOrigin(storageMetadata.origin, targetOrigin)) {
    return {
      inspected: false,
      reason: 'Origin mismatch rejected by cross-origin guard.',
      localStorage: { available: false, totalKeys: 0, authEntries: [] },
      sessionStorage: { available: false, totalKeys: 0, authEntries: [] },
      indexedDb: { available: false, databases: [], authDatabases: [] },
      detectedMechanisms: [],
    };
  }

  const detectedMechanisms = new Set();

  const classifyEntries = (entries = [], area) => {
    const authEntries = [];
    for (const entry of entries) {
      const keyName = String(entry.key || '');
      let matchedPattern = null;
      for (const rule of AUTH_STORAGE_KEY_PATTERNS) {
        if (rule.pattern.test(keyName)) {
          matchedPattern = rule;
          break;
        }
      }

      const hasJwt = Boolean(entry.structure?.jwt);
      const nestedAuthKeys = (entry.structure?.jsonKeys || []).filter((k) =>
        /(access_?token|refresh_?token|id_?token|expires_?(at|in)|token_?type|session|jwt|auth)/i.test(k)
      );

      let score = 0;
      const evidence = [];

      if (matchedPattern) {
        score += 45;
        evidence.push(`Key matches ${matchedPattern.label}`);
      }
      if (hasJwt) {
        score += 40;
        evidence.push(`Contains structured JWT (${entry.structure.jwt.alg})`);
      }
      if (nestedAuthKeys.length > 0) {
        score += Math.min(35, nestedAuthKeys.length * 14);
        evidence.push(`JSON fields indicate token/session object (${nestedAuthKeys.slice(0, 4).join(', ')})`);
      }
      if (entry.structure?.shape === 'high_entropy_token' && /(token|auth|sess|key|jwt|user)/i.test(keyName)) {
        score += 25;
        evidence.push('High-entropy token shape');
      }

      if (score >= 40) {
        const mechanism = matchedPattern?.mechanism || (hasJwt ? 'JWT browser storage token' : `${area} authentication entry`);
        detectedMechanisms.add(mechanism);

        authEntries.push({
          key: keyName,
          area,
          score: Math.min(100, score),
          confidence: score >= 75 ? 'High' : 'Medium',
          mechanism,
          rotationRisk: Boolean(matchedPattern?.rotationRisk || /refresh/i.test(keyName)),
          evidence,
          structure: {
            length: entry.structure?.length || 0,
            shape: entry.structure?.shape || 'unknown',
            jwtSummary: entry.structure?.jwt || null,
            nestedAuthKeys,
          },
          preservable: area === 'localStorage' || area === 'sessionStorage',
          restorationNote: area === 'sessionStorage'
            ? 'SessionStorage is tab-isolated; restored within target tab lifecycle only.'
            : 'LocalStorage can be captured and restored cleanly within matching origin if not device-bound.',
        });
      }
    }
    return authEntries;
  };

  const lsEntries = classifyEntries(storageMetadata.localStorage?.entries || [], 'localStorage');
  const ssEntries = classifyEntries(storageMetadata.sessionStorage?.entries || [], 'sessionStorage');

  const idbList = Array.isArray(storageMetadata.indexedDb?.databases)
    ? storageMetadata.indexedDb.databases
    : [];

  const authDatabases = [];
  for (const dbInfo of idbList) {
    const dbName = String(dbInfo.name || '');
    const storeNames = Array.isArray(dbInfo.objectStores) ? dbInfo.objectStores : [];
    const nameMatch = AUTH_INDEXEDDB_NAME_PATTERNS.some((re) => re.test(dbName));
    const storeMatch = storeNames.some((s) => /(auth|token|session|user|oidc|credential|key)/i.test(s));

    if (nameMatch || storeMatch) {
      const hasWebCryptoRisk = /firebase|msal|oidc|key|crypto/i.test(dbName) ||
        storeNames.some((s) => /key|crypto|credential/i.test(s));

      detectedMechanisms.add(`IndexedDB auth store (${dbName})`);
      authDatabases.push({
        name: dbName,
        version: dbInfo.version || null,
        objectStores: storeNames,
        confidence: nameMatch && storeMatch ? 'High' : 'Medium',
        preservable: false,
        note: hasWebCryptoRisk
          ? 'IndexedDB store detected. Non-extractable WebCrypto keys or structured SDK objects cannot be safely exported/replayed.'
          : 'IndexedDB auth store detected. Full complex IDB schema replay is unsupported to avoid corrupting app state.',
      });
    }
  }

  return {
    inspected: true,
    localStorage: {
      available: Boolean(storageMetadata.localStorage?.available),
      totalKeys: Number(storageMetadata.localStorage?.totalKeys || 0),
      authEntries: lsEntries,
    },
    sessionStorage: {
      available: Boolean(storageMetadata.sessionStorage?.available),
      totalKeys: Number(storageMetadata.sessionStorage?.totalKeys || 0),
      authEntries: ssEntries,
    },
    indexedDb: {
      available: Boolean(storageMetadata.indexedDb?.available),
      databases: idbList,
      authDatabases,
    },
    detectedMechanisms: Array.from(detectedMechanisms),
  };
}

