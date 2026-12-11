/**
 * Origin-Validated Local Session Storage Adapter
 * Enforces canonical origin matching while keeping cookies and storage payloads
 * directly accessible as unencrypted Chrome cookie JSON per user preference.
 */

import { isSameOrigin, normalizeOrigin } from '../shared/origin-utils.js';

export class SecureStorage {
  /**
   * @param {import('./key-manager.js').KeyManager} [keyManager]
   */
  constructor(keyManager = null) {
    this.keyManager = keyManager;
  }

  /**
   * Validate canonical origin and return direct structured session payload.
   *
   * @param {string} origin
   * @param {object} payload
   * @returns {Promise<object>}
   */
  async sealSessionPayload(origin, payload) {
    const canonicalOrigin = normalizeOrigin(origin);
    if (!canonicalOrigin) {
      throw new Error('Cannot store session data without a valid canonical origin.');
    }

    return {
      encrypted: false,
      origin: canonicalOrigin,
      ...payload,
    };
  }

  /**
   * Retrieve plaintext session payload while enforcing exact origin match.
   *
   * @param {string} origin
   * @param {object} storedPayload
   * @returns {Promise<object>}
   */
  async unsealSessionPayload(origin, storedPayload) {
    const canonicalOrigin = normalizeOrigin(origin);
    if (!canonicalOrigin) {
      throw new Error('Cannot read session data without a valid canonical origin.');
    }
    if (!storedPayload || typeof storedPayload !== 'object') {
      throw new Error('Session payload is missing or corrupted.');
    }
    if (storedPayload.encrypted !== false && storedPayload.v === 1 && storedPayload.alg === 'AES-256-GCM') {
      throw new Error('This older snapshot was saved in encrypted mode. Delete it and re-capture in unencrypted mode.');
    }
    if (storedPayload.origin && !isSameOrigin(storedPayload.origin, canonicalOrigin)) {
      throw new Error('Session payload origin mismatch rejected by cross-origin guard.');
    }
    return storedPayload;
  }

  /**
   * Package local profiles & cookie data directly as unencrypted JSON.
   */
  async createPlaintextBackup(backupBundle) {
    return {
      format: 'sessionvault-json-backup',
      version: 1,
      encrypted: false,
      exportedAt: Date.now(),
      ...backupBundle,
    };
  }
}
