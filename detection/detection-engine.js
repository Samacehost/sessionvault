/**
 * Main Authentication Detection Orchestrator
 * Coordinates Cookie, Storage, Token, CSRF, Network, and Confidence Engines
 * to build an authoritative authentication profile for a target origin.
 */

import { extractDomain, isInspectableUrl, isSameOrigin, normalizeOrigin } from '../shared/origin-utils.js';
import { analyzeCookies } from './cookie-detector.js';
import { analyzeStorage } from './storage-detector.js';
import { analyzeTokens } from './token-detector.js';
import { analyzeCsrf } from './csrf-detector.js';
import { analyzeNetworkAndBehavior } from './network-detector.js';
import { computeConfidenceProfile } from './confidence-engine.js';

export class DetectionEngine {
  /**
   * @param {object} deps
   * @param {import('../background/cookie-manager.js').CookieManager} deps.cookieManager
   * @param {import('./network-detector.js').NetworkObserver} deps.networkObserver
   * @param {import('../database/profile-repository.js').ProfileRepository} deps.repository
   * @param {object} [deps.chromeApi]
   */
  constructor({ cookieManager, networkObserver, repository, chromeApi = globalThis.chrome }) {
    this.cookieManager = cookieManager;
    this.networkObserver = networkObserver;
    this.repository = repository;
    this.chromeApi = chromeApi;
  }

  /**
   * Run DOM & storage inspection scripts on a matching tab using chrome.scripting.
   * Safe against cross-origin mismatch and missing tab errors.
   *
   * @param {number} tabId
   * @param {string} targetOrigin
   * @returns {Promise<{ domSignals: object|null, storageMetadata: object|null }>}
   */
  async inspectTabContext(tabId, targetOrigin) {
    if (!tabId || !this.chromeApi?.scripting?.executeScript) {
      return { domSignals: null, storageMetadata: null };
    }

    try {
      const tab = await this.chromeApi.tabs.get(tabId);
      if (!tab?.url || !isSameOrigin(tab.url, targetOrigin)) {
        return { domSignals: null, storageMetadata: null };
      }

      const [domRes] = await this.chromeApi.scripting.executeScript({
        target: { tabId },
        files: ['content/inspector.js'],
      });

      const [storageRes] = await this.chromeApi.scripting.executeScript({
        target: { tabId },
        files: ['content/storage-inspector.js'],
      });

      // Fallback execute via message if script returned global helper rather than direct result
      let domSignals = domRes?.result || null;
      let storageMetadata = storageRes?.result || null;

      if (!domSignals) {
        domSignals = await this.chromeApi.tabs.sendMessage(tabId, { action: 'SV_INSPECT_DOM' }).catch(() => null);
      }
      if (!storageMetadata) {
        storageMetadata = await this.chromeApi.tabs.sendMessage(tabId, {
          action: 'SV_INSPECT_STORAGE',
          expectedOrigin: targetOrigin,
        }).catch(() => null);
      }

      return {
        domSignals: domSignals?.origin && isSameOrigin(domSignals.origin, targetOrigin) ? domSignals : domSignals,
        storageMetadata: storageMetadata?.origin && isSameOrigin(storageMetadata.origin, targetOrigin) ? storageMetadata : null,
      };
    } catch {
      return { domSignals: null, storageMetadata: null };
    }
  }

  /**
   * Find an open tab matching the target origin when tabId is not explicitly supplied.
   *
   * @param {string} targetOrigin
   * @returns {Promise<object|null>}
   */
  async findTabForOrigin(targetOrigin) {
    if (!this.chromeApi?.tabs?.query) return null;
    try {
      const tabs = await this.chromeApi.tabs.query({});
      return tabs.find((t) => {
        const u = t.url || t.pendingUrl;
        return u && isSameOrigin(u, targetOrigin);
      }) || null;
    } catch {
      return null;
    }
  }

  /**
   * Perform full authentication architecture inspection for a canonical origin.
   *
   * @param {string} urlOrOrigin
   * @param {{ tabId?: number, favIconUrl?: string, title?: string }} [context]
   * @returns {Promise<object>}
   */
  async inspectOrigin(urlOrOrigin, context = {}) {
    const origin = normalizeOrigin(urlOrOrigin);
    if (!origin) {
      throw new Error('Cannot inspect invalid or unsupported URL scheme. Only http/https origins are supported.');
    }

    const domain = extractDomain(origin);
    const existingProfile = await this.repository.getProfile(origin);

    let tabId = context.tabId || null;
    let tabMeta = null;
    if (!tabId) {
      tabMeta = await this.findTabForOrigin(origin);
      tabId = tabMeta?.id || null;
    } else if (this.chromeApi?.tabs?.get) {
      tabMeta = await this.chromeApi.tabs.get(tabId).catch(() => null);
    }

    const cookies = await this.cookieManager.getCookiesForOrigin(origin, tabId);
    const cookieAnalysis = analyzeCookies(cookies, origin);

    const { domSignals, storageMetadata } = await this.inspectTabContext(tabId, origin);
    const storageAnalysis = analyzeStorage(storageMetadata, origin);

    const rawNetworkState = await this.networkObserver.loadState(origin);
    const networkAnalysis = analyzeNetworkAndBehavior(rawNetworkState, domSignals);

    const tokenAnalysis = analyzeTokens(cookieAnalysis, storageAnalysis, networkAnalysis);
    const csrfAnalysis = analyzeCsrf(cookieAnalysis, domSignals, networkAnalysis);

    const confidenceProfile = computeConfidenceProfile({
      cookieAnalysis,
      storageAnalysis,
      tokenAnalysis,
      csrfAnalysis,
      networkAnalysis,
      existingProfile,
    });

    const authType = this.determinePrimaryAuthType(cookieAnalysis, tokenAnalysis, storageAnalysis, networkAnalysis);

    const safeFavIcon = (context.favIconUrl || tabMeta?.favIconUrl || existingProfile?.favIconUrl || '');
    const title = domSignals?.title || context.title || tabMeta?.title || existingProfile?.title || domain;

    const inspectionResult = {
      origin,
      domain,
      title,
      favIconUrl: safeFavIcon.startsWith('http') || safeFavIcon.startsWith('data:image/') ? safeFavIcon : '',
      authType,
      detectedMechanisms: confidenceProfile.detectedMechanisms,
      confidence: confidenceProfile.confidence,
      confidenceScore: confidenceProfile.score,
      overallAssessment: confidenceProfile.overallAssessment,
      lifecycleStatus: confidenceProfile.lifecycleStatus,
      preservationCapabilities: confidenceProfile.preservationCapabilities,
      cookieAnalysis,
      storageAnalysis,
      tokenAnalysis,
      csrfAnalysis,
      networkAnalysis,
      domSignals: domSignals
        ? {
            hasPasswordField: Boolean(domSignals.hasPasswordField),
            hasLogoutControl: Boolean(domSignals.hasLogoutControl),
            hasUserIndicator: Boolean(domSignals.hasUserIndicator),
            hasOAuthButtons: Boolean(domSignals.hasOAuthButtons),
            hasMfaCue: Boolean(domSignals.hasMfaCue),
            hasCaptchaCue: Boolean(domSignals.hasCaptchaCue),
            hasWebAuthnHint: Boolean(domSignals.hasWebAuthnHint),
            pathname: domSignals.pathname || '/',
          }
        : null,
      lastInspectedAt: Date.now(),
      lastAccessedAt: Date.now(),
    };

    return inspectionResult;
  }

  /**
   * Discover all active sessions across BOTH currently open Chrome tabs (cookies + DOM/storage)
   * AND closed tabs still retaining active auth cookies in Chrome's cookie store.
   *
   * @returns {Promise<{ openSessions: object[], closedSessions: object[], discovered: object[] }>}
   */
  async discoverAllActiveSessions() {
    const nowSec = Math.floor(Date.now() / 1000);
    const openTabByOrigin = new Map();

    if (this.chromeApi?.tabs?.query) {
      const tabs = await this.chromeApi.tabs.query({}).catch(() => []);
      for (const t of tabs || []) {
        const u = t.url || t.pendingUrl;
        if (!u || !isInspectableUrl(u)) continue;
        const origin = normalizeOrigin(u);
        if (!origin) continue;
        if (!openTabByOrigin.has(origin) || t.active) {
          openTabByOrigin.set(origin, t);
        }
      }
    }

    const openSessions = [];
    for (const [origin, tab] of openTabByOrigin.entries()) {
      try {
        const inspection = await this.inspectOrigin(origin, {
          tabId: tab.id,
          favIconUrl: tab.favIconUrl || '',
          title: tab.title || origin,
        });

        const hasAuthEvidence =
          (inspection.cookieAnalysis?.authCookieCount || 0) > 0 ||
          (inspection.cookieAnalysis?.candidateCookieCount || 0) > 0 ||
          (inspection.storageAnalysis?.localStorage?.authEntries?.length || 0) > 0 ||
          (inspection.storageAnalysis?.sessionStorage?.authEntries?.length || 0) > 0 ||
          (inspection.storageAnalysis?.indexedDb?.authDatabases?.length || 0) > 0 ||
          Boolean(inspection.domSignals?.hasLogoutControl) ||
          Boolean(inspection.domSignals?.hasUserIndicator) ||
          (inspection.cookieAnalysis?.totalCookies || 0) > 0;

        if (hasAuthEvidence) {
          openSessions.push({
            ...inspection,
            discoverySource: 'open_tab',
            tabId: tab.id,
          });
        }
      } catch {
        // Skip unreachable tab without aborting scan
      }
    }

    // Group stored cookies across all stores to catch active sessions whose tabs are closed
    const allCookies = await this.cookieManager.getAllCookiesAcrossStores();
    const cookiesByHost = new Map();

    for (const cookie of allCookies) {
      if (!cookie.session && typeof cookie.expirationDate === 'number' && cookie.expirationDate > 0 && cookie.expirationDate <= nowSec) {
        continue; // Ignore expired cookies when discovering active closed-tab sessions
      }
      const cleanHost = String(cookie.domain || '').trim().replace(/^\./, '').toLowerCase();
      if (!cleanHost) continue;
      if (!cookiesByHost.has(cleanHost)) {
        cookiesByHost.set(cleanHost, []);
      }
      cookiesByHost.get(cleanHost).push(cookie);
    }

    const closedSessions = [];
    for (const [host, hostCookies] of cookiesByHost.entries()) {
      const hasSecure = hostCookies.some((c) => Boolean(c.secure));
      const closedOrigin = normalizeOrigin(`${hasSecure ? 'https' : 'http'}://${host}`);
      if (!closedOrigin || openTabByOrigin.has(closedOrigin)) {
        continue; // Open tabs already received deeper DOM + storage inspection above
      }

      const cookieAnalysis = analyzeCookies(hostCookies, closedOrigin);
      const nonExpiredAuthCount = (cookieAnalysis.cookies || []).filter((c) =>
        c.isLikelyAuth ||
        (c.category === 'candidate_auth' && (c.metadata.httpOnly || (c.metadata.secure && c.score >= 40)))
      ).length;

      if (nonExpiredAuthCount === 0) {
        continue; // Filter out pure tracker/ad/telemetry/consent domains
      }

      const storageAnalysis = analyzeStorage(null, closedOrigin);
      const rawNetworkState = await this.networkObserver.loadState(closedOrigin);
      const networkAnalysis = analyzeNetworkAndBehavior(rawNetworkState, null);
      const tokenAnalysis = analyzeTokens(cookieAnalysis, storageAnalysis, networkAnalysis);
      const csrfAnalysis = analyzeCsrf(cookieAnalysis, null, networkAnalysis);
      const existingProfile = await this.repository.getProfile(closedOrigin);

      const confidenceProfile = computeConfidenceProfile({
        cookieAnalysis,
        storageAnalysis,
        tokenAnalysis,
        csrfAnalysis,
        networkAnalysis,
        existingProfile,
      });

      const authType = this.determinePrimaryAuthType(cookieAnalysis, tokenAnalysis, storageAnalysis, networkAnalysis);

      closedSessions.push({
        origin: closedOrigin,
        domain: host,
        title: existingProfile?.title || host,
        favIconUrl: existingProfile?.favIconUrl || '',
        authType,
        detectedMechanisms: confidenceProfile.detectedMechanisms,
        confidence: confidenceProfile.confidence,
        confidenceScore: confidenceProfile.score,
        overallAssessment: confidenceProfile.overallAssessment,
        lifecycleStatus: confidenceProfile.lifecycleStatus,
        preservationCapabilities: confidenceProfile.preservationCapabilities,
        cookieAnalysis,
        storageAnalysis,
        tokenAnalysis,
        csrfAnalysis,
        networkAnalysis,
        domSignals: null,
        discoverySource: 'closed_tab_cookies',
        lastInspectedAt: Date.now(),
        lastAccessedAt: existingProfile?.lastAccessedAt || Date.now(),
      });
    }

    closedSessions.sort((a, b) => (b.confidenceScore || 0) - (a.confidenceScore || 0));
    openSessions.sort((a, b) => (b.confidenceScore || 0) - (a.confidenceScore || 0));

    return {
      openSessions,
      closedSessions,
      discovered: [...openSessions, ...closedSessions],
    };
  }

  /**
   * Derive crisp human-readable Authentication Type summary.
   */
  determinePrimaryAuthType(cookieAnalysis, tokenAnalysis, storageAnalysis, networkAnalysis) {
    const hasCookies = (cookieAnalysis?.authCookieCount || 0) > 0;
    const hasStorage =
      (storageAnalysis?.localStorage?.authEntries?.length || 0) > 0 ||
      (storageAnalysis?.sessionStorage?.authEntries?.length || 0) > 0;
    const hasTokens = (tokenAnalysis?.tokenCount || 0) > 0;

    if (hasCookies && hasStorage) return 'Hybrid (Cookies + Browser Storage Tokens)';
    if (hasCookies && tokenAnalysis?.hasJwt) return 'JWT / Token Cookie Session';
    if (hasCookies) return 'Server Cookie Session';
    if (hasStorage && tokenAnalysis?.hasJwt) return 'SPA JWT Storage Token';
    if (hasStorage || hasTokens) return 'Token-Based Browser Auth';
    if ((storageAnalysis?.indexedDb?.authDatabases?.length || 0) > 0) return 'IndexedDB SDK Auth';
    if (networkAnalysis?.behavioralSummary?.hasLoginForm) return 'Login Gate (Unauthenticated)';
    return 'Unclassified / Minimal Auth';
  }
}

