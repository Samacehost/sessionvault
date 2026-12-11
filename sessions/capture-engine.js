/**
 * Session Capture Engine
 * Captures user-approved cookies & authorized browser storage, detects cookie changes,
 * tracks expiry metadata, and encrypts payloads via SecureStorage (AES-256-GCM).
 */

import { CookieManager } from '../background/cookie-manager.js';
import { analyzeCookies } from '../detection/cookie-detector.js';
import { buildCookieExportUrl, isSameOrigin, normalizeOrigin } from '../shared/origin-utils.js';

/**
 * Format a raw Chrome cookie into the standard 11-field JSON export structure
 * matching cookies.txt (`url`, `domain`, `name`, `value`, `hostOnly`, `path`,
 * `secure`, `httpOnly`, `sameSite`, `session`, `expirationDate`).
 *
 * @param {object} rawCookie
 * @param {string} origin
 * @returns {object}
 */
export function formatCookieEntry(rawCookie, origin = '') {
  const isSession = Boolean(rawCookie.session);
  return {
    url: buildCookieExportUrl(rawCookie, origin),
    domain: rawCookie.domain,
    name: rawCookie.name,
    value: rawCookie.value,
    hostOnly: Boolean(rawCookie.hostOnly),
    path: rawCookie.path || '/',
    secure: Boolean(rawCookie.secure),
    httpOnly: Boolean(rawCookie.httpOnly),
    sameSite: rawCookie.sameSite || 'unspecified',
    session: isSession,
    expirationDate: isSession ? 0 : (typeof rawCookie.expirationDate === 'number' ? rawCookie.expirationDate : 0),
  };
}

export class CaptureEngine {
  /**
   * @param {object} deps
   * @param {import('../detection/detection-engine.js').DetectionEngine} deps.detectionEngine
   * @param {import('../background/cookie-manager.js').CookieManager} deps.cookieManager
   * @param {import('./compatibility-engine.js').CompatibilityEngine} deps.compatibilityEngine
   * @param {import('../security/secure-storage.js').SecureStorage} deps.secureStorage
   * @param {import('../database/profile-repository.js').ProfileRepository} deps.repository
   * @param {object} [deps.chromeApi]
   */
  constructor({
    detectionEngine,
    cookieManager,
    compatibilityEngine,
    secureStorage,
    repository,
    chromeApi = globalThis.chrome,
  }) {
    this.detectionEngine = detectionEngine;
    this.cookieManager = cookieManager;
    this.compatibilityEngine = compatibilityEngine;
    this.secureStorage = secureStorage;
    this.repository = repository;
    this.chromeApi = chromeApi;
  }

  /**
   * Capture session state ONLY after explicit user action or per-origin user consent.
   *
   * @param {string} urlOrOrigin
   * @param {{ tabId?: number, label?: string, userApproved?: boolean, isAutoCapture?: boolean }} options
   * @returns {Promise<object>}
   */
  async captureSession(urlOrOrigin, options = {}) {
    const origin = normalizeOrigin(urlOrOrigin);
    if (!origin) {
      throw new Error('Cannot capture session: invalid website origin.');
    }

    const existingProfile = await this.repository.getProfile(origin);
    if (options.isAutoCapture) {
      if (existingProfile?.autoCaptureApproved !== true) {
        throw new Error('Automatic capture rejected: explicit per-site user approval is required.');
      }
    } else if (options.userApproved !== true) {
      throw new Error('Explicit user confirmation is required before capturing session data.');
    }

    // Resolve open tab early so cookie storeId and DOM storage can both be captured
    const tabId = options.tabId || (await this.detectionEngine.findTabForOrigin(origin))?.id || null;

    // 1. Run fresh intelligent inspection so capture reflects current auth architecture
    const inspection = await this.detectionEngine.inspectOrigin(origin, {
      tabId,
    });

    await this.compatibilityEngine.recordInspection(inspection);

    // 2. Capture origin-scoped cookies via Chrome Cookies API (supports HttpOnly, parent domain & partitioned)
    const allOriginCookies = await this.cookieManager.getCookiesForOrigin(origin, tabId);
    const selected = selectOriginCookies(allOriginCookies, origin, inspection.cookieAnalysis);
    const analysisByName = selected.analysisByName;
    const capturedCookies = selected.preferredEntries.map((item) => item.formatted);
    const authCookieCount = selected.authCookieCount;

    // 3. Capture ONLY identified auth keys from LocalStorage & SessionStorage (never unrelated keys!)
    const localKeys = (inspection.storageAnalysis?.localStorage?.authEntries || []).map((e) => e.key);
    const sessionKeys = (inspection.storageAnalysis?.sessionStorage?.authEntries || []).map((e) => e.key);
    let capturedLocalStorage = {};
    let capturedSessionStorage = {};

    if (tabId && (localKeys.length > 0 || sessionKeys.length > 0) && this.chromeApi?.tabs?.sendMessage) {
      try {
        const tab = await this.chromeApi.tabs.get(tabId);
        if (tab?.url && isSameOrigin(tab.url, origin)) {
          // Ensure storage-inspector listener exists
          await this.chromeApi.scripting.executeScript({
            target: { tabId },
            files: ['content/storage-inspector.js'],
          }).catch(() => {});

          const storageCapture = await this.chromeApi.tabs.sendMessage(tabId, {
            action: 'SV_CAPTURE_STORAGE',
            expectedOrigin: origin,
            localKeys,
            sessionKeys,
          });

          if (storageCapture?.ok && isSameOrigin(storageCapture.origin, origin)) {
            capturedLocalStorage = storageCapture.localStorage || {};
            capturedSessionStorage = storageCapture.sessionStorage || {};
          }
        }
      } catch {
        // Storage capture unavailable (e.g. tab navigated away); proceed with cookie state
      }
    }

    let totalStorageCaptured = Object.keys(capturedLocalStorage).length + Object.keys(capturedSessionStorage).length;
    if (capturedCookies.length === 0 && totalStorageCaptured === 0 && selected.fallbackEntries.length > 0) {
      // Fallback: if site only sets unrecognized/low-entropy cookies on the authorized origin, include them cleanly
      for (const item of selected.fallbackEntries) {
        capturedCookies.push(item.formatted);
      }
    }

    if (capturedCookies.length === 0 && totalStorageCaptured === 0) {
      throw new Error(
        `No cookies or browser storage auth entries were found on ${origin}. Confirm host permission includes parent domain (*.domain) and that the site has active session cookies/storage.`
      );
    }

    // 4. Compute expiration summary & cookie change fingerprint relative to previous snapshot
    const previousSessions = await this.repository.getSessionsByOrigin(origin);
    const latestPrevious = previousSessions[0] || null;
    const changeFingerprint = CookieManager.computeChangeFingerprint(capturedCookies);
    const changedFromPrevious = latestPrevious ? latestPrevious.changeFingerprint !== changeFingerprint : true;

    const { expiresAt, expirationLabel } = computeExpirationSummary(
      capturedCookies,
      analysisByName,
      inspection.tokenAnalysis
    );

    // 5. Store validated session payload cleanly as plaintext JSON bound to origin
    const sessionPayload = await this.secureStorage.sealSessionPayload(origin, {
      cookies: capturedCookies,
      localStorage: capturedLocalStorage,
      sessionStorage: capturedSessionStorage,
      capturedOrigin: origin,
    });

    const capturedAt = Date.now();
    const sessionId = `sess_${capturedAt}_${Math.random().toString(36).slice(2, 8)}`;

    const sessionRecord = {
      id: sessionId,
      origin,
      domain: inspection.domain,
      label: (options.label || '').trim() || (options.isAutoCapture ? 'Auto-updated session' : `Snapshot ${new Date(capturedAt).toLocaleString()}`),
      capturedAt,
      expiresAt,
      expirationLabel,
      cookieCount: capturedCookies.length,
      authCookieCount,
      httpOnlyCount: capturedCookies.filter((c) => c.httpOnly).length,
      storageKeyCount: totalStorageCaptured,
      localStorageKeys: Object.keys(capturedLocalStorage),
      sessionStorageKeys: Object.keys(capturedSessionStorage),
      changeFingerprint,
      changedFromPrevious,
      hasSessionOnlyCookies: capturedCookies.some((c) => c.session),
      cookies: capturedCookies,
      localStorage: capturedLocalStorage,
      sessionStorage: capturedSessionStorage,
      sessionPayload,
      isAutoCapture: Boolean(options.isAutoCapture),
    };

    await this.repository.saveSession(sessionRecord);
    await this.compatibilityEngine.recordCaptureOutcome(origin, sessionRecord);

    await this.repository.appendAuditLog({
      type: 'session_capture',
      origin,
      status: 'ok',
      summary: `${options.isAutoCapture ? 'Auto-captured' : 'Captured'} session (${sessionRecord.cookieCount} cookies, ${sessionRecord.storageKeyCount} storage entries).`,
    });

    return sessionRecord;
  }

  /**
   * Collect and deduplicate live cookies across multiple open & closed session origins
   * in standard unencrypted Chrome cookie JSON format (`cookies.txt` schema).
   *
   * @param {Array<string|{ origin: string, tabId?: number }>} targets
   * @param {{ skipExpired?: boolean }} [options]
   * @returns {Promise<{ cookies: object[], cookieOriginCount: number, zeroCookieOrigins: string[] }>}
   */
  async collectCookiesForTargets(targets = [], { skipExpired = true } = {}) {
    const uniqueTargets = new Map();
    for (const item of targets || []) {
      const origin = normalizeOrigin(typeof item === 'string' ? item : item?.origin);
      if (!origin) continue;
      const tabId = typeof item === 'object' && item?.tabId ? item.tabId : undefined;
      if (!uniqueTargets.has(origin) || (tabId && !uniqueTargets.get(origin).tabId)) {
        uniqueTargets.set(origin, { origin, tabId });
      }
    }

    const dedupedCookies = [];
    const seenKeys = new Set();
    let cookieOriginCount = 0;
    const zeroCookieOrigins = [];

    for (const { origin, tabId } of uniqueTargets.values()) {
      const rawCookies = await this.cookieManager.getCookiesForOrigin(origin, tabId);
      const selected = selectOriginCookies(rawCookies, origin, null, { skipExpired });

      if (selected.preferredEntries.length === 0) {
        zeroCookieOrigins.push(origin);
        continue;
      }

      cookieOriginCount++;
      for (const item of selected.preferredEntries) {
        if (!seenKeys.has(item.dedupKey)) {
          seenKeys.add(item.dedupKey);
          dedupedCookies.push(item.formatted);
        }
      }
    }

    return {
      cookies: dedupedCookies,
      cookieOriginCount,
      zeroCookieOrigins,
    };
  }
}

function buildRawCookieDedupKey(rawCookie) {
  const pk = rawCookie.partitionKey ? JSON.stringify(rawCookie.partitionKey) : '';
  return `${rawCookie.storeId || '0'}|${pk}|${rawCookie.domain}|${rawCookie.path || '/'}|${rawCookie.name}|${rawCookie.secure ? '1' : '0'}`;
}

/**
 * Filter, analyze, and format origin cookies consistently for capture and batch export.
 */
function selectOriginCookies(rawCookies, origin, precomputedAnalysis = null, { skipExpired = false } = {}) {
  const nowSec = Math.floor(Date.now() / 1000);
  const activeRaw = skipExpired
    ? (rawCookies || []).filter(
        (c) => c.session || typeof c.expirationDate !== 'number' || c.expirationDate <= 0 || c.expirationDate > nowSec
      )
    : (rawCookies || []);

  const cookieAnalysis = precomputedAnalysis || analyzeCookies(activeRaw, origin);
  const analysisByName = new Map(
    (cookieAnalysis?.cookies || []).map((c) => [`${c.metadata.domain}|${c.metadata.path}|${c.name}`, c])
  );

  const preferredEntries = [];
  const fallbackEntries = [];
  let authCookieCount = 0;

  for (const rawCookie of activeRaw) {
    const metaKey = `${rawCookie.domain}|${rawCookie.path || '/'}|${rawCookie.name}`;
    const analyzed = analysisByName.get(metaKey);
    const entry = {
      raw: rawCookie,
      formatted: formatCookieEntry(rawCookie, origin),
      dedupKey: buildRawCookieDedupKey(rawCookie),
    };

    fallbackEntries.push(entry);

    if (analyzed && analyzed.category === 'telemetry_or_pref') {
      continue;
    }
    if (analyzed && ['session_auth', 'jwt_or_token_cookie', 'refresh_token'].includes(analyzed.category)) {
      authCookieCount++;
    }

    preferredEntries.push(entry);
  }

  return {
    analysisByName,
    preferredEntries,
    fallbackEntries,
    authCookieCount,
  };
}

/**
 * Determine earliest relevant auth expiry timestamp across cookies and JWTs.
 */
function computeExpirationSummary(capturedCookies, analysisByName, tokenAnalysis) {
  const authExpiriesMs = [];

  for (const c of capturedCookies) {
    const metaKey = `${c.domain}|${c.path || '/'}|${c.name}`;
    const analyzed = analysisByName?.get(metaKey);
    const isAuth = analyzed
      ? ['session_auth', 'jwt_or_token_cookie', 'refresh_token', 'candidate_auth'].includes(analyzed.category)
      : c.httpOnly;
    if (isAuth && !c.session && typeof c.expirationDate === 'number' && c.expirationDate > 0) {
      authExpiriesMs.push(c.expirationDate * 1000);
    }
  }

  for (const t of tokenAnalysis?.tokens || []) {
    if (t.hasExpiration && typeof t.ttlSeconds === 'number') {
      authExpiriesMs.push(Date.now() + t.ttlSeconds * 1000);
    }
  }

  if (authExpiriesMs.length > 0) {
    const earliest = Math.min(...authExpiriesMs);
    return {
      expiresAt: earliest,
      expirationLabel: `Expires ${new Date(earliest).toLocaleString()}`,
    };
  }

  const hasSessionScoped = capturedCookies.some((c) => c.session);
  return {
    expiresAt: null,
    expirationLabel: hasSessionScoped ? 'Browser session-scoped (no fixed expiry)' : 'No explicit expiration metadata',
  };
}

