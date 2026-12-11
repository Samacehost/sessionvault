/**
 * Post-Restoration Authentication Verification Engine
 * Verifies actual website authentication state after cookie/storage replay.
 * Never reports successful restoration unless authenticated signals are verified.
 */

import { RESTORATION_RESULTS, RESTORATION_RESULT_LABELS } from '../shared/constants.js';
import { isSameOrigin, normalizeOrigin } from '../shared/origin-utils.js';

export class VerificationEngine {
  /**
   * @param {object} deps
   * @param {import('../background/cookie-manager.js').CookieManager} deps.cookieManager
   * @param {import('../detection/network-detector.js').NetworkObserver} deps.networkObserver
   * @param {object} [deps.chromeApi]
   */
  constructor({ cookieManager, networkObserver, chromeApi = globalThis.chrome }) {
    this.cookieManager = cookieManager;
    this.networkObserver = networkObserver;
    this.chromeApi = chromeApi;
  }

  /**
   * Inspect loaded target tab to verify whether session restoration kept user authenticated.
   *
   * @param {number} tabId
   * @param {string} targetOrigin
   * @param {object} context
   * @param {number} context.startedAtMs
   * @param {number} context.restoredCookiesCount
   * @param {number} context.skippedExpiredCount
   * @param {number} context.restoredStorageCount
   * @returns {Promise<object>}
   */
  async verifyRestoration(tabId, targetOrigin, context) {
    const origin = normalizeOrigin(targetOrigin);
    if (!origin) {
      return buildOutcome(RESTORATION_RESULTS.RESTORATION_UNSUPPORTED, 'Invalid target origin.');
    }

    const tab = await this.chromeApi?.tabs?.get(tabId).catch(() => null);
    if (!tab?.url) {
      return buildOutcome(
        RESTORATION_RESULTS.PARTIALLY_RESTORED,
        'Restored session artifacts, but target tab could not be inspected for verification.'
      );
    }

    // 1. Check redirect away to external SSO / login path
    let finalPath = '/';
    let redirectedToDifferentOrigin = false;
    try {
      const parsed = new URL(tab.url);
      finalPath = parsed.pathname.toLowerCase();
      redirectedToDifferentOrigin = !isSameOrigin(parsed.origin, origin);
    } catch {
      finalPath = '/';
    }

    const isLoginPath = /\/(login|signin|sign-in|log-in|auth|sso|oauth\/authorize|account\/login)\b/.test(finalPath);
    if (redirectedToDifferentOrigin && /login|auth|sso|oauth|accounts\./i.test(tab.url)) {
      return buildOutcome(
        RESTORATION_RESULTS.REQUIRES_USER_INTERVENTION,
        `Site redirected to external identity provider (${new URL(tab.url).hostname}) during verification.`
      );
    }

    // 2. Inspect loaded DOM signals on same-origin tab
    let domSignals = null;
    if (!redirectedToDifferentOrigin && this.chromeApi?.scripting?.executeScript) {
      try {
        const [res] = await this.chromeApi.scripting.executeScript({
          target: { tabId },
          files: ['content/inspector.js'],
        });
        domSignals = res?.result || null;
      } catch {
        domSignals = null;
      }
    }

    // 3. Check network anomalies recorded after restoration started
    const netState = await this.networkObserver.loadState(origin);
    const recent401Or403 = (netState?.recentEvents || []).filter(
      (ev) => ev.ts >= (context.startedAtMs || 0) && ev.type === 'http_status' && (ev.statusCode === 401 || ev.statusCode === 403)
    );

    // 4. Verify whether restored cookies survived server response after reload
    const postCookies = await this.cookieManager.getCookiesForOrigin(origin);
    const survivingAuthCookies = postCookies.filter((c) => c.httpOnly || /sess|sid|auth|token|jwt/i.test(c.name));

    // Evaluate evidence honestly without overclaiming
    if (domSignals?.hasMfaCue || domSignals?.hasCaptchaCue) {
      return buildOutcome(
        RESTORATION_RESULTS.REQUIRES_USER_INTERVENTION,
        'Website displayed an MFA, OTP, or anti-bot verification challenge after reload.'
      );
    }

    if (domSignals?.hasExpiredTextCue) {
      return buildOutcome(
        RESTORATION_RESULTS.SESSION_EXPIRED,
        'Website explicitly displayed a session expiration notice after loading.'
      );
    }

    if (isLoginPath || domSignals?.hasPasswordField || domSignals?.hasLoginFormAction) {
      if (context.restoredCookiesCount > 0 && survivingAuthCookies.length === 0) {
        return buildOutcome(
          RESTORATION_RESULTS.SESSION_REVOKED,
          'Server cleared/invalidated restored session cookies and redirected to a login prompt.'
        );
      }
      if (recent401Or403.some((e) => e.statusCode === 401)) {
        return buildOutcome(
          RESTORATION_RESULTS.SESSION_REVOKED,
          'Server returned HTTP 401 Unauthorized and presented a login form.'
        );
      }
      if (context.skippedExpiredCount > 0 && context.restoredCookiesCount === 0) {
        return buildOutcome(
          RESTORATION_RESULTS.SESSION_EXPIRED,
          'Saved session cookies were already expired and website requires sign-in.'
        );
      }
      return buildOutcome(
        RESTORATION_RESULTS.SESSION_REVOKED,
        'Website presented a sign-in form; the server-side session likely expired or was revoked.'
      );
    }

    if (recent401Or403.length > 0 && !domSignals?.hasLogoutControl && !domSignals?.hasUserIndicator) {
      return buildOutcome(
        RESTORATION_RESULTS.SESSION_REVOKED,
        `Detected HTTP ${recent401Or403[0].statusCode} authentication rejection during page verification.`
      );
    }

    // Positive verification criteria: authenticated UI cues + no login gate + surviving artifacts
    const hasPositiveDomAuth = Boolean(domSignals?.hasLogoutControl || domSignals?.hasUserIndicator);
    const hasPartialSkips = (context.skippedExpiredCount || 0) > 0;

    if (hasPositiveDomAuth && !hasPartialSkips && (survivingAuthCookies.length > 0 || context.restoredStorageCount > 0)) {
      return buildOutcome(
        RESTORATION_RESULTS.SUCCESSFULLY_RESTORED,
        `Authenticated UI signals verified on ${origin} (${survivingAuthCookies.length} auth cookie(s) active, ${context.restoredStorageCount} storage key(s) applied).`,
        {
          verifiedSignals: {
            logoutControl: Boolean(domSignals?.hasLogoutControl),
            userIndicator: Boolean(domSignals?.hasUserIndicator),
            survivingAuthCookies: survivingAuthCookies.length,
          },
        }
      );
    }

    if (hasPositiveDomAuth && hasPartialSkips) {
      return buildOutcome(
        RESTORATION_RESULTS.PARTIALLY_RESTORED,
        'Authenticated cues detected, though one or more saved cookies were expired and skipped.'
      );
    }

    // Ambiguous state: neither login gate nor explicit user/logout UI indicator confirmed
    return buildOutcome(
      RESTORATION_RESULTS.PARTIALLY_RESTORED,
      'Cookies/storage were restored without triggering a login prompt, but explicit signed-in UI indicators could not be conclusively verified on the landing page.'
    );
  }
}

function buildOutcome(result, summary, extra = {}) {
  return {
    result,
    resultLabel: RESTORATION_RESULT_LABELS[result] || result,
    summary,
    verifiedAt: Date.now(),
    ...extra,
  };
}

