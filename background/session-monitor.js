/**
 * Passive MV3 Session Monitor
 * Coordinates permitted webRequest listeners, cookie mutation tracking,
 * and approved auto-capture prompts without silent/unauthorized capturing.
 */

import { CSRF_COOKIE_PATTERNS, KNOWN_SESSION_COOKIE_PATTERNS } from '../shared/constants.js';
import { normalizeOrigin } from '../shared/origin-utils.js';

export class SessionMonitor {
  /**
   * @param {object} deps
   * @param {import('../detection/network-detector.js').NetworkObserver} deps.networkObserver
   * @param {import('../database/profile-repository.js').ProfileRepository} deps.repository
   * @param {(origin: string, reason: string) => Promise<void>} [deps.onApprovedAutoCapture]
   * @param {object} [deps.chromeApi]
   */
  constructor({ networkObserver, repository, onApprovedAutoCapture, chromeApi = globalThis.chrome }) {
    this.networkObserver = networkObserver;
    this.repository = repository;
    this.onApprovedAutoCapture = onApprovedAutoCapture;
    this.chromeApi = chromeApi;
    this.listenersAttached = false;
    this.autoCaptureDebounce = new Map();

    // Stable handler references so webRequest listeners can be dynamically synced as permissions change
    this._onBeforeSendHeaders = (details) => {
      this.networkObserver.recordRequestHeaders(details).catch(() => {});
    };
    this._onHeadersReceived = (details) => {
      this.networkObserver.recordResponseHeaders(details).catch(() => {});
    };
    this._onBeforeRedirect = (details) => {
      this.networkObserver.recordRedirect(details).catch(() => {});
    };
  }

  /**
   * Register non-blocking Manifest V3 permission, cookie, and scoped webRequest listeners.
   */
  attachListeners() {
    if (this.listenersAttached || !this.chromeApi) return;
    this.listenersAttached = true;

    if (this.chromeApi.permissions?.onAdded) {
      try {
        this.chromeApi.permissions.onAdded.addListener(() => {
          this.syncWebRequestListeners().catch(() => {});
        });
      } catch {
        // ignore
      }
    }

    if (this.chromeApi.permissions?.onRemoved) {
      try {
        this.chromeApi.permissions.onRemoved.addListener(() => {
          this.syncWebRequestListeners().catch(() => {});
        });
      } catch {
        // ignore
      }
    }

    if (this.chromeApi.cookies?.onChanged) {
      try {
        this.chromeApi.cookies.onChanged.addListener((changeInfo) => {
          this.handleCookieChange(changeInfo).catch(() => {});
        });
      } catch {
        // ignore
      }
    }

    this.syncWebRequestListeners().catch(() => {});
  }

  /**
   * Attach webRequest listeners strictly for user-granted origins.
   * Avoids registering webRequest listeners when zero host permissions are active,
   * preventing Chrome's host-permission warning on clean install.
   */
  async syncWebRequestListeners() {
    const webRequest = this.chromeApi?.webRequest;
    if (!webRequest) return;

    // Detach previous listeners first before applying updated origin scope
    try {
      webRequest.onBeforeSendHeaders?.removeListener(this._onBeforeSendHeaders);
      webRequest.onHeadersReceived?.removeListener(this._onHeadersReceived);
      webRequest.onBeforeRedirect?.removeListener(this._onBeforeRedirect);
    } catch {
      // ignore
    }

    let grantedOrigins = [];
    if (this.chromeApi?.permissions?.getAll) {
      try {
        const all = await this.chromeApi.permissions.getAll();
        grantedOrigins = (all?.origins || []).filter((o) => /^https?:\/\//i.test(o));
      } catch {
        grantedOrigins = [];
      }
    }

    // Never register global webRequest listeners with zero granted host permissions
    if (grantedOrigins.length === 0) {
      return;
    }

    const filter = {
      urls: grantedOrigins,
      types: ['main_frame', 'sub_frame', 'xmlhttprequest'],
    };

    if (webRequest.onBeforeSendHeaders) {
      try {
        webRequest.onBeforeSendHeaders.addListener(
          this._onBeforeSendHeaders,
          filter,
          ['requestHeaders']
        );
      } catch {
        // Fallback if rejected by browser policy
      }
    }

    if (webRequest.onHeadersReceived) {
      try {
        webRequest.onHeadersReceived.addListener(
          this._onHeadersReceived,
          filter,
          ['responseHeaders']
        );
      } catch {
        // ignore
      }
    }

    if (webRequest.onBeforeRedirect) {
      try {
        webRequest.onBeforeRedirect.addListener(
          this._onBeforeRedirect,
          filter
        );
      } catch {
        // ignore
      }
    }
  }

  /**
   * Track relevant cookie mutations ONLY for origins that already have user-saved profiles.
   * Never captures unrelated websites' cookies.
   *
   * @param {object} changeInfo
   */
  async handleCookieChange(changeInfo) {
    const cookie = changeInfo?.cookie;
    if (!cookie?.domain) return;

    const cleanHost = cookie.domain.replace(/^\./, '').toLowerCase();
    const isLikelyRelevantName =
      Boolean(cookie.httpOnly) ||
      KNOWN_SESSION_COOKIE_PATTERNS.some((sig) => sig.pattern.test(cookie.name)) ||
      CSRF_COOKIE_PATTERNS.some((re) => re.test(cookie.name));

    if (!isLikelyRelevantName) return;

    const candidateOrigins = [
      `https://${cleanHost}`,
      `http://${cleanHost}`,
    ];

    for (const candidateOrigin of candidateOrigins) {
      const origin = normalizeOrigin(candidateOrigin);
      if (!origin) continue;
      const profile = await this.repository.getProfile(origin);
      if (!profile) continue; // Only monitor websites explicitly tracked by user!

      // Detect logout/revocation removal vs session rotation
      if (changeInfo.removed && changeInfo.cause === 'explicit') {
        await this.repository.saveProfile({
          ...profile,
          lastCookieChangeAt: Date.now(),
          lastCookieChangeNote: `Relevant cookie "${cookie.name}" removed (${changeInfo.cause}).`,
        });
      } else if (!changeInfo.removed) {
        await this.repository.saveProfile({
          ...profile,
          lastCookieChangeAt: Date.now(),
          lastCookieChangeNote: `Relevant cookie "${cookie.name}" updated.`,
        });

        // Perform automatic re-capture ONLY if user explicitly approved auto-capture for this specific origin
        if (profile.autoCaptureApproved === true && typeof this.onApprovedAutoCapture === 'function') {
          const lastRun = this.autoCaptureDebounce.get(origin) || 0;
          if (Date.now() - lastRun > 15_000) {
            this.autoCaptureDebounce.set(origin, Date.now());
            await this.onApprovedAutoCapture(origin, `Cookie mutation (${cookie.name})`).catch(() => {});
          }
        }
      }
    }
  }
}

