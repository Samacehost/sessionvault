/**
 * Chrome Cookies API Manager
 * Reads HttpOnly/Secure/SameSite/Domain/Path cookies cleanly and performs
 * strictly origin-validated cookie restoration with per-cookie compatibility checks.
 */

import { assessCookieRestorability } from '../detection/cookie-detector.js';
import {
  buildCookieRestoreUrl,
  cookieAppliesToOrigin,
  extractDomain,
  getRegistrableDomain,
  normalizeOrigin,
} from '../shared/origin-utils.js';

export class CookieManager {
  /**
   * @param {object} [chromeApi]
   */
  constructor(chromeApi = globalThis.chrome) {
    this.chromeApi = chromeApi;
  }

  /**
   * Resolve Chrome cookie storeId for a tab when available (supports default & incognito stores).
   *
   * @param {number|null|undefined} tabId
   * @returns {Promise<string|null>}
   */
  async resolveStoreIdForTab(tabId) {
    if (!tabId || !this.chromeApi?.cookies?.getAllStores) return null;
    try {
      const stores = await this.chromeApi.cookies.getAllStores();
      const match = (stores || []).find((s) => Array.isArray(s.tabIds) && s.tabIds.includes(tabId));
      return match?.id || null;
    } catch {
      return null;
    }
  }

  /**
   * Retrieve all cookies scoped to an origin, including path-scoped, HttpOnly,
   * parent-domain, and Chrome CHIPS partitioned cookies.
   *
   * @param {string} urlOrOrigin
   * @param {number|null} [tabId=null]
   * @returns {Promise<object[]>}
   */
  async getCookiesForOrigin(urlOrOrigin, tabId = null) {
    const origin = normalizeOrigin(urlOrOrigin);
    if (!origin || !this.chromeApi?.cookies?.getAll) {
      return [];
    }

    const hostname = extractDomain(origin);
    const storeId = await this.resolveStoreIdForTab(tabId);
    const storeOpt = storeId ? { storeId } : {};

    const queries = [
      this.chromeApi.cookies.getAll({ url: origin, ...storeOpt }).catch(() => []),
      this.chromeApi.cookies.getAll({ url: origin, partitionKey: {}, ...storeOpt }).catch(() => []),
    ];

    if (hostname) {
      const regDomain = getRegistrableDomain(hostname);
      const parts = hostname.split('.');
      const domainCandidates = new Set([hostname, regDomain]);
      for (let i = 1; i < parts.length - 1; i++) {
        const sub = parts.slice(i).join('.');
        if (sub.length >= regDomain.length) {
          domainCandidates.add(sub);
        }
      }

      for (const dom of domainCandidates) {
        queries.push(this.chromeApi.cookies.getAll({ domain: dom, ...storeOpt }).catch(() => []));
        queries.push(this.chromeApi.cookies.getAll({ domain: dom, partitionKey: {}, ...storeOpt }).catch(() => []));
      }
    }

    const batches = await Promise.all(queries);
    const dedup = new Map();
    for (const batch of batches) {
      for (const c of batch || []) {
        if (!cookieAppliesToOrigin(c, origin)) continue;
        const pk = c.partitionKey ? JSON.stringify(c.partitionKey) : '';
        const key = `${c.storeId || '0'}|${pk}|${c.domain}|${c.path}|${c.name}`;
        if (!dedup.has(key)) {
          dedup.set(key, c);
        }
      }
    }

    return Array.from(dedup.values());
  }

  /**
   * Retrieve all cookies across all accessible Chrome cookie stores (covering both
   * open tabs and closed-tab persisted/session cookies, plus CHIPS partitioned cookies).
   *
   * @returns {Promise<object[]>}
   */
  async getAllCookiesAcrossStores() {
    if (!this.chromeApi?.cookies?.getAll) {
      return [];
    }

    const queries = [];
    if (typeof this.chromeApi.cookies.getAllStores === 'function') {
      const stores = await this.chromeApi.cookies.getAllStores().catch(() => []);
      if (Array.isArray(stores) && stores.length > 0) {
        for (const store of stores) {
          queries.push(this.chromeApi.cookies.getAll({ storeId: store.id }).catch(() => []));
          queries.push(this.chromeApi.cookies.getAll({ storeId: store.id, partitionKey: {} }).catch(() => []));
        }
      }
    }

    if (queries.length === 0) {
      queries.push(this.chromeApi.cookies.getAll({}).catch(() => []));
      queries.push(this.chromeApi.cookies.getAll({ partitionKey: {} }).catch(() => []));
    }

    const batches = await Promise.all(queries);
    const dedup = new Map();
    for (const batch of batches) {
      for (const c of batch || []) {
        if (!c?.name || !c?.domain) continue;
        const pk = c.partitionKey ? JSON.stringify(c.partitionKey) : '';
        const key = `${c.storeId || '0'}|${pk}|${c.domain}|${c.path}|${c.name}`;
        if (!dedup.has(key)) {
          dedup.set(key, c);
        }
      }
    }

    return Array.from(dedup.values());
  }

  /**
   * Restore captured cookies for a verified target origin without overriding browser-protected constraints.
   *
   * @param {string} targetOrigin
   * @param {object[]} savedCookies
   * @returns {Promise<object>}
   */
  async restoreCookies(targetOrigin, savedCookies = []) {
    const origin = normalizeOrigin(targetOrigin);
    if (!origin) {
      throw new Error('Cannot restore cookies for invalid target origin.');
    }
    if (!this.chromeApi?.cookies?.set) {
      throw new Error('Chrome Cookies API unavailable.');
    }

    const nowSec = Date.now() / 1000;
    const summary = {
      attempted: savedCookies.length,
      restoredCount: 0,
      skippedExpiredCount: 0,
      unsupportedCount: 0,
      failedCount: 0,
      details: [],
    };

    for (const cookie of savedCookies) {
      if (!cookieAppliesToOrigin(cookie, origin)) {
        summary.unsupportedCount++;
        summary.details.push({
          name: cookie.name,
          status: 'unsupported',
          reason: 'Origin/domain mismatch blocked by cross-origin guard.',
        });
        continue;
      }

      if (!cookie.session && typeof cookie.expirationDate === 'number' && cookie.expirationDate <= nowSec) {
        summary.skippedExpiredCount++;
        summary.details.push({
          name: cookie.name,
          status: 'expired',
          reason: 'Cookie expiration timestamp already passed.',
        });
        continue;
      }

      const compat = assessCookieRestorability(cookie, origin);
      if (!compat.supported) {
        summary.unsupportedCount++;
        summary.details.push({
          name: cookie.name,
          status: 'unsupported',
          reason: compat.reason,
        });
        continue;
      }

      const restoreUrl = buildCookieRestoreUrl(cookie, origin);
      if (!restoreUrl) {
        summary.unsupportedCount++;
        summary.details.push({
          name: cookie.name,
          status: 'unsupported',
          reason: 'Unable to construct valid cookie restoration URL.',
        });
        continue;
      }

      const setPayload = {
        url: restoreUrl,
        name: cookie.name,
        value: cookie.value,
        path: cookie.path || '/',
        secure: Boolean(cookie.secure),
        httpOnly: Boolean(cookie.httpOnly),
        sameSite: normalizeSameSite(cookie.sameSite),
      };

      // Chrome requires omitting `domain` for hostOnly and `__Host-` prefixed cookies.
      if (!cookie.hostOnly && !cookie.name.startsWith('__Host-') && cookie.domain) {
        setPayload.domain = cookie.domain;
      }

      if (!cookie.session && typeof cookie.expirationDate === 'number') {
        setPayload.expirationDate = cookie.expirationDate;
      }

      if (cookie.storeId) {
        setPayload.storeId = cookie.storeId;
      }

      try {
        const result = await this.chromeApi.cookies.set(setPayload);
        if (result) {
          summary.restoredCount++;
          summary.details.push({
            name: cookie.name,
            status: 'restored',
            httpOnly: Boolean(result.httpOnly),
            secure: Boolean(result.secure),
          });
        } else {
          summary.failedCount++;
          summary.details.push({
            name: cookie.name,
            status: 'failed',
            reason: 'Chrome rejected cookie write.',
          });
        }
      } catch (err) {
        summary.failedCount++;
        summary.details.push({
          name: cookie.name,
          status: 'failed',
          reason: err?.message || 'Chrome cookies.set error.',
        });
      }
    }

    return summary;
  }

  /**
   * Compute lightweight cookie signature fingerprint (name+length+expiry hash without secrets)
   * to detect auth cookie changes across captures.
   *
   * @param {object[]} cookies
   * @returns {string}
   */
  static computeChangeFingerprint(cookies = []) {
    return cookies
      .map((c) => `${c.name}:${(c.value || '').length}:${c.session ? 'S' : Math.round(c.expirationDate || 0)}:${c.domain}`)
      .sort()
      .join('|');
  }
}

function normalizeSameSite(sameSite) {
  const val = String(sameSite || 'unspecified').toLowerCase();
  if (val === 'no_restriction' || val === 'none') return 'no_restriction';
  if (val === 'lax') return 'lax';
  if (val === 'strict') return 'strict';
  return 'unspecified';
}

