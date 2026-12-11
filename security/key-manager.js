/**
 * Vault Access State Manager (Direct Local Access Mode)
 * Operates without passphrase gating or local encryption per user preference.
 */

export class KeyManager {
  /**
   * @param {import('../database/indexeddb.js').IndexedDbClient} db
   * @param {object} [chromeApi]
   */
  constructor(db, chromeApi = globalThis.chrome) {
    this.db = db;
    this.chromeApi = chromeApi;
  }

  async hardenSessionStorage() {
    const sessionArea = this.chromeApi?.storage?.session;
    if (sessionArea && typeof sessionArea.setAccessLevel === 'function') {
      try {
        await sessionArea.setAccessLevel({ accessLevel: 'TRUSTED_CONTEXTS' });
      } catch {
        // Ignore when unsupported
      }
    }
  }

  /**
   * Direct access status (unencrypted local mode).
   */
  async getStatus() {
    return {
      initialized: true,
      unlocked: true,
      encryptionEnabled: false,
      strictMemoryOnly: false,
    };
  }

  async initializeVault() {
    return this.getStatus();
  }

  async unlockVault() {
    return this.getStatus();
  }

  async lockVault() {
    return this.getStatus();
  }

  async getActiveKey() {
    return { directPlaintextMode: true };
  }

  async requireActiveKey() {
    return { directPlaintextMode: true };
  }

  static get AUTO_LOCK_ALARM() {
    return 'sessionvault_auto_lock';
  }
}
