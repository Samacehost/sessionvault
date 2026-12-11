/**
 * Session Restoration Engine
 * Executes strict origin-verified cookie & storage restoration, tab hydration reload,
 * and post-load authentication verification.
 */

import { RESTORATION_RESULTS, RESTORATION_RESULT_LABELS } from '../shared/constants.js';
import { hasOriginPermission } from '../background/permission-manager.js';
import { analyzeCookies } from '../detection/cookie-detector.js';
import { isSameOrigin, normalizeOrigin } from '../shared/origin-utils.js';

export class RestorationEngine {
  /**
   * @param {object} deps
   * @param {import('../database/profile-repository.js').ProfileRepository} deps.repository
   * @param {import('../security/secure-storage.js').SecureStorage} deps.secureStorage
   * @param {import('../background/cookie-manager.js').CookieManager} deps.cookieManager
   * @param {import('./verification-engine.js').VerificationEngine} deps.verificationEngine
   * @param {import('./compatibility-engine.js').CompatibilityEngine} deps.compatibilityEngine
   * @param {object} [deps.chromeApi]
   */
  constructor({
    repository,
    secureStorage,
    cookieManager,
    verificationEngine,
    compatibilityEngine,
    chromeApi = globalThis.chrome,
  }) {
    this.repository = repository;
    this.secureStorage = secureStorage;
    this.cookieManager = cookieManager;
    this.verificationEngine = verificationEngine;
    this.compatibilityEngine = compatibilityEngine;
    this.chromeApi = chromeApi;
  }

  /**
   * Restore a saved session for a target origin and verify resulting authenticated state.
   *
   * @param {string} targetUrlOrOrigin
   * @param {{ sessionId?: string, tabId?: number, userConfirmed?: boolean }} options
   * @returns {Promise<object>}
   */
  async restoreSession(targetUrlOrOrigin, options = {}) {
    if (options.userConfirmed !== true) {
      throw new Error('Explicit user confirmation is required before restoring a session.');
    }

    const targetOrigin = normalizeOrigin(targetUrlOrOrigin);
    if (!targetOrigin) {
      throw new Error('Invalid target website URL or origin.');
    }

    // 1. Identify saved profile and selected snapshot
    const profile = await this.repository.getProfile(targetOrigin);
    const sessions = await this.repository.getSessionsByOrigin(targetOrigin);
    const sessionRecord = options.sessionId
      ? await this.repository.getSessionById(options.sessionId)
      : sessions[0];

    if (!sessionRecord) {
      throw new Error(`No saved session snapshot found for ${targetOrigin}.`);
    }

    // 2. Strict origin verification: prevent cross-origin restoration
    if (!isSameOrigin(sessionRecord.origin, targetOrigin)) {
      throw new Error('Origin mismatch: saved session does not belong to target origin.');
    }

    // Verify permission granted for target origin
    const permitted = await hasOriginPermission(targetOrigin, this.chromeApi);
    if (!permitted) {
      throw new Error(`Host permission for ${targetOrigin} is required before restoration.`);
    }

    if (profile?.overallAssessment === 'Restoration unsupported') {
      const report = {
        origin: targetOrigin,
        sessionId: sessionRecord.id,
        result: RESTORATION_RESULTS.RESTORATION_UNSUPPORTED,
        resultLabel: RESTORATION_RESULT_LABELS[RESTORATION_RESULTS.RESTORATION_UNSUPPORTED],
        summary: 'Site profile indicates authentication relies on unsupported browser-bound mechanisms.',
      };
      await this.compatibilityEngine.recordRestorationOutcome(targetOrigin, report);
      return report;
    }

    // 3. Load plaintext session payload while validating canonical origin binding
    const rawPayload = sessionRecord.sessionPayload
      || sessionRecord.encryptedPayload
      || {
        encrypted: false,
        origin: sessionRecord.origin,
        capturedOrigin: sessionRecord.origin,
        cookies: sessionRecord.cookies || [],
        localStorage: sessionRecord.localStorage || {},
        sessionStorage: sessionRecord.sessionStorage || {},
      };
    const payloadData = await this.secureStorage.unsealSessionPayload(targetOrigin, rawPayload);
    if (!isSameOrigin(payloadData.capturedOrigin || targetOrigin, targetOrigin)) {
      throw new Error('Saved session origin check failed.');
    }

    const cookies = Array.isArray(payloadData.cookies)
      ? payloadData.cookies
      : (Array.isArray(sessionRecord.cookies) ? sessionRecord.cookies : []);
    const localStoragePayload = payloadData.localStorage || sessionRecord.localStorage || {};
    const sessionStoragePayload = payloadData.sessionStorage || sessionRecord.sessionStorage || {};
    const hasStorageToRestore =
      Object.keys(localStoragePayload).length > 0 || Object.keys(sessionStoragePayload).length > 0;

    // 4. Pre-flight expiration check for persistent auth cookies via CookieDetector
    const nowSec = Date.now() / 1000;
    const cookieAnalysis = analyzeCookies(cookies, targetOrigin);
    const authNames = new Set(
      (cookieAnalysis.cookies || [])
        .filter((c) => c.isLikelyAuth || c.category === 'candidate_auth')
        .map((c) => c.name)
    );
    const authCookies = authNames.size > 0
      ? cookies.filter((c) => authNames.has(c.name))
      : cookies.filter((c) => c.httpOnly);
    const persistentAuthCookies = authCookies.filter((c) => !c.session && typeof c.expirationDate === 'number' && c.expirationDate > 0);
    const allPersistentAuthExpired =
      authCookies.length > 0 &&
      persistentAuthCookies.length === authCookies.length &&
      persistentAuthCookies.every((c) => c.expirationDate <= nowSec);

    if (allPersistentAuthExpired && !hasStorageToRestore) {
      const report = {
        origin: targetOrigin,
        sessionId: sessionRecord.id,
        result: RESTORATION_RESULTS.SESSION_EXPIRED,
        resultLabel: RESTORATION_RESULT_LABELS[RESTORATION_RESULTS.SESSION_EXPIRED],
        summary: 'All captured persistent authentication cookies have expired locally. Sign in again to capture a fresh session.',
      };
      await this.compatibilityEngine.recordRestorationOutcome(targetOrigin, report);
      await this.repository.appendAuditLog({
        type: 'session_restore',
        origin: targetOrigin,
        status: 'expired',
        summary: report.summary,
      });
      return report;
    }

    const startedAtMs = Date.now();

    // 5. Restore supported cookies via Chrome Cookies API
    const cookieResult = await this.cookieManager.restoreCookies(targetOrigin, cookies);

    if (cookieResult.restoredCount === 0 && !hasStorageToRestore) {
      const resultCode = cookieResult.skippedExpiredCount > 0
        ? RESTORATION_RESULTS.SESSION_EXPIRED
        : RESTORATION_RESULTS.RESTORATION_UNSUPPORTED;
      const report = {
        origin: targetOrigin,
        sessionId: sessionRecord.id,
        cookieResult,
        result: resultCode,
        resultLabel: RESTORATION_RESULT_LABELS[resultCode],
        summary: cookieResult.skippedExpiredCount > 0
          ? 'Saved cookies have already expired and no storage tokens exist to restore.'
          : 'No compatible cookies or storage entries could be written to Chrome.',
      };
      await this.compatibilityEngine.recordRestorationOutcome(targetOrigin, report);
      return report;
    }

    // 6. Open or reuse/reload matching origin tab & hydrate browser storage cleanly
    const targetUrl = targetUrlOrOrigin.startsWith('http') ? targetUrlOrOrigin : `${targetOrigin}/`;
    const tab = await this.openOrNavigateAndWait(targetUrl, targetOrigin, options.tabId);

    let restoredStorageCount = 0;
    if (hasStorageToRestore) {
      const loadedTab = await this.chromeApi.tabs.get(tab.id).catch(() => null);
      if (loadedTab?.url && isSameOrigin(loadedTab.url, targetOrigin)) {
        await this.chromeApi.scripting.executeScript({
          target: { tabId: tab.id },
          files: ['content/storage-inspector.js'],
        }).catch(() => {});

        const storeRes = await this.chromeApi.tabs.sendMessage(tab.id, {
          action: 'SV_RESTORE_STORAGE',
          expectedOrigin: targetOrigin,
          payload: {
            localStorage: localStoragePayload,
            sessionStorage: sessionStoragePayload,
          },
        }).catch(() => null);

        if (storeRes?.ok) {
          restoredStorageCount = (storeRes.restoredLocal || 0) + (storeRes.restoredSession || 0);
          // Reload once so SPA frameworks initialize cleanly with both restored cookies + storage
          await this.reloadAndWait(tab.id);
        }
      }
    }

    // Allow client SPA/redirects a brief settle window before verifying DOM state
    await delay(650);

    // 7. Verify resulting authentication status (never assume success before verification!)
    const verification = await this.verificationEngine.verifyRestoration(tab.id, targetOrigin, {
      startedAtMs,
      restoredCookiesCount: cookieResult.restoredCount,
      skippedExpiredCount: cookieResult.skippedExpiredCount,
      restoredStorageCount,
    });

    const report = {
      origin: targetOrigin,
      sessionId: sessionRecord.id,
      tabId: tab.id,
      cookieResult,
      restoredStorageCount,
      ...verification,
    };

    // 8. Persist outcome in Compatibility Engine & Audit Log
    await this.compatibilityEngine.recordRestorationOutcome(targetOrigin, report);
    await this.repository.appendAuditLog({
      type: 'session_restore',
      origin: targetOrigin,
      status: report.result,
      summary: `Restoration outcome [${report.resultLabel}]: ${cookieResult.restoredCount} cookie(s), ${restoredStorageCount} storage entry/entries. ${report.summary}`,
    });

    return report;
  }

  async openOrNavigateAndWait(targetUrl, targetOrigin, preferredTabId) {
    if (preferredTabId) {
      const existing = await this.chromeApi.tabs.get(preferredTabId).catch(() => null);
      if (existing) {
        if (existing.url && isSameOrigin(existing.url, targetOrigin)) {
          await this.chromeApi.tabs.update(existing.id, { active: true });
          await this.reloadAndWait(existing.id);
          return existing;
        }
        const waitPromise = this.waitForTabComplete(existing.id, 12_000);
        await this.chromeApi.tabs.update(existing.id, { url: targetUrl, active: true });
        await waitPromise;
        return existing;
      }
    }

    const tabs = await this.chromeApi.tabs.query({});
    const match = tabs.find((t) => t.url && isSameOrigin(t.url, targetOrigin));
    if (match) {
      await this.chromeApi.tabs.update(match.id, { active: true });
      await this.reloadAndWait(match.id);
      return match;
    }

    let createdId = null;
    const waitPromise = new Promise((resolve) => {
      if (!this.chromeApi?.tabs?.onUpdated) {
        resolve();
        return;
      }
      let done = false;
      const timer = setTimeout(() => {
        if (done) return;
        done = true;
        this.chromeApi.tabs.onUpdated.removeListener(onUpdated);
        resolve();
      }, 12_000);
      const onUpdated = (updatedTabId, changeInfo) => {
        if (createdId !== null && updatedTabId === createdId && changeInfo.status === 'complete') {
          if (done) return;
          done = true;
          clearTimeout(timer);
          this.chromeApi.tabs.onUpdated.removeListener(onUpdated);
          resolve();
        }
      };
      this.chromeApi.tabs.onUpdated.addListener(onUpdated);
    });

    const created = await this.chromeApi.tabs.create({ url: targetUrl, active: true });
    createdId = created.id;
    await waitPromise;
    return created;
  }

  async reloadAndWait(tabId) {
    const waitPromise = this.waitForTabComplete(tabId, 12_000);
    await this.chromeApi.tabs.reload(tabId);
    await waitPromise;
  }

  waitForTabComplete(tabId, timeoutMs = 12_000) {
    return new Promise((resolve) => {
      if (!this.chromeApi?.tabs?.onUpdated) {
        resolve();
        return;
      }

      let done = false;
      const timer = setTimeout(() => {
        if (done) return;
        done = true;
        this.chromeApi.tabs.onUpdated.removeListener(onUpdated);
        resolve();
      }, timeoutMs);

      const onUpdated = (updatedTabId, changeInfo) => {
        if (updatedTabId === tabId && changeInfo.status === 'complete') {
          if (done) return;
          done = true;
          clearTimeout(timer);
          this.chromeApi.tabs.onUpdated.removeListener(onUpdated);
          resolve();
        }
      };

      this.chromeApi.tabs.onUpdated.addListener(onUpdated);
    });
  }
}

function delay(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}
