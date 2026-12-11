/**
 * Repository for Website Profiles, Encrypted Session Snapshots,
 * Sanitized Network Observations, and Local Security Audit Logs.
 */

import { STORES } from '../database/indexeddb.js';
import { normalizeOrigin } from '../shared/origin-utils.js';
import { sanitizeLogMessage } from '../shared/state-helpers.js';

const MAX_AUDIT_ENTRIES = 250;

export class ProfileRepository {
  /**
   * @param {import('./indexeddb.js').IndexedDbClient} db
   */
  constructor(db) {
    this.db = db;
  }

  /**
   * @param {string} origin
   */
  async getProfile(origin) {
    const canonical = normalizeOrigin(origin);
    if (!canonical) return null;
    return (await this.db.get(STORES.PROFILES, canonical)) || null;
  }

  /**
   * @returns {Promise<object[]>}
   */
  async getAllProfiles() {
    const rows = (await this.db.getAll(STORES.PROFILES)) || [];
    return rows.sort((a, b) => (b.updatedAt || 0) - (a.updatedAt || 0));
  }

  /**
   * Save or update a website authentication & compatibility profile.
   *
   * @param {object} profile
   */
  async saveProfile(profile) {
    const canonical = normalizeOrigin(profile.origin);
    if (!canonical) {
      throw new Error('Invalid origin for website profile.');
    }
    const existing = await this.getProfile(canonical);
    const now = Date.now();
    const record = {
      ...existing,
      ...profile,
      origin: canonical,
      createdAt: existing?.createdAt || profile.createdAt || now,
      updatedAt: now,
    };
    await this.db.put(STORES.PROFILES, record);
    return record;
  }

  /**
   * Delete a website profile and all its saved encrypted sessions & observations.
   *
   * @param {string} origin
   */
  async deleteProfileAndSessions(origin) {
    const canonical = normalizeOrigin(origin);
    if (!canonical) return;
    const sessions = await this.getSessionsByOrigin(canonical);
    for (const s of sessions) {
      await this.db.delete(STORES.SESSIONS, s.id);
    }
    await this.db.delete(STORES.OBSERVATIONS, canonical);
    await this.db.delete(STORES.PROFILES, canonical);
  }

  /**
   * @param {string} origin
   * @returns {Promise<object[]>}
   */
  async getSessionsByOrigin(origin) {
    const canonical = normalizeOrigin(origin);
    if (!canonical) return [];
    const list = (await this.db.getByIndex(STORES.SESSIONS, 'origin', canonical)) || [];
    return list.sort((a, b) => (b.capturedAt || 0) - (a.capturedAt || 0));
  }

  /**
   * @param {string} sessionId
   */
  async getSessionById(sessionId) {
    if (!sessionId) return null;
    return (await this.db.get(STORES.SESSIONS, sessionId)) || null;
  }

  /**
   * @returns {Promise<object[]>}
   */
  async getAllSessions() {
    const list = (await this.db.getAll(STORES.SESSIONS)) || [];
    return list.sort((a, b) => (b.capturedAt || 0) - (a.capturedAt || 0));
  }

  /**
   * @param {object} sessionRecord
   */
  async saveSession(sessionRecord) {
    const canonical = normalizeOrigin(sessionRecord.origin);
    if (!canonical) {
      throw new Error('Cannot save session without canonical origin.');
    }
    const record = {
      ...sessionRecord,
      origin: canonical,
    };
    await this.db.put(STORES.SESSIONS, record);
    return record;
  }

  /**
   * @param {string} sessionId
   */
  async deleteSession(sessionId) {
    if (!sessionId) return;
    await this.db.delete(STORES.SESSIONS, sessionId);
  }

  /**
   * @param {string} origin
   */
  async getObservations(origin) {
    const canonical = normalizeOrigin(origin);
    if (!canonical) return null;
    return (await this.db.get(STORES.OBSERVATIONS, canonical)) || null;
  }

  /**
   * Persist sanitized (metadata-only) network/behavioral observations for an origin.
   *
   * @param {string} origin
   * @param {object} observationState
   */
  async saveObservations(origin, observationState) {
    const canonical = normalizeOrigin(origin);
    if (!canonical) return;
    await this.db.put(STORES.OBSERVATIONS, {
      ...observationState,
      origin: canonical,
      updatedAt: Date.now(),
    });
  }

  /**
   * Record a redacted security/action audit event locally.
   *
   * @param {{ type: string, origin?: string, summary: string, status?: string }} entry
   */
  async appendAuditLog(entry) {
    const id = `evt_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`;
    const record = {
      id,
      timestamp: Date.now(),
      type: entry.type || 'info',
      origin: entry.origin ? normalizeOrigin(entry.origin) : null,
      status: entry.status || 'ok',
      summary: sanitizeLogMessage(entry.summary || ''),
    };
    await this.db.put(STORES.AUDIT_LOG, record);

    const all = await this.db.getAll(STORES.AUDIT_LOG);
    if (all && all.length > MAX_AUDIT_ENTRIES) {
      const sorted = all.sort((a, b) => (a.timestamp || 0) - (b.timestamp || 0));
      const excess = sorted.slice(0, all.length - MAX_AUDIT_ENTRIES);
      for (const old of excess) {
        await this.db.delete(STORES.AUDIT_LOG, old.id);
      }
    }

    return record;
  }

  /**
   * @returns {Promise<object[]>}
   */
  async getAuditLogs(limit = 100) {
    const all = (await this.db.getAll(STORES.AUDIT_LOG)) || [];
    return all.sort((a, b) => (b.timestamp || 0) - (a.timestamp || 0)).slice(0, limit);
  }

  async clearAuditLogs() {
    await this.db.clear(STORES.AUDIT_LOG);
  }

  /**
   * Compute dashboard overview KPIs strictly from local IndexedDB data.
   */
  async getDashboardMetrics() {
    const [profiles, sessions] = await Promise.all([
      this.getAllProfiles(),
      this.getAllSessions(),
    ]);

    const now = Date.now();
    const expiredSessionsCount = sessions.filter((s) => s.expiresAt && s.expiresAt <= now).length;
    const activeProfilesCount = profiles.filter((p) => {
      const hasNonExpired = sessions.some((s) => s.origin === p.origin && (!s.expiresAt || s.expiresAt > now));
      return hasNonExpired || p.lifecycleStatus === 'restoration_verified';
    }).length;

    let lastActivityAt = null;
    for (const s of sessions) {
      if (!lastActivityAt || (s.capturedAt && s.capturedAt > lastActivityAt)) {
        lastActivityAt = s.capturedAt;
      }
    }
    for (const p of profiles) {
      const ts = Math.max(p.lastCaptureAt || 0, p.lastRestorationAt || 0, p.lastInspectedAt || 0);
      if (ts && (!lastActivityAt || ts > lastActivityAt)) {
        lastActivityAt = ts;
      }
    }

    return {
      totalSavedWebsites: profiles.length,
      totalSavedSessions: sessions.length,
      activeSavedProfiles: activeProfilesCount,
      expiredSessions: expiredSessionsCount,
      lastActivityAt,
      recentlyAccessed: profiles
        .slice()
        .sort((a, b) => (b.lastAccessedAt || b.updatedAt || 0) - (a.lastAccessedAt || a.updatedAt || 0))
        .slice(0, 8),
    };
  }
}

