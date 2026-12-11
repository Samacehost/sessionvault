/**
 * MV3 Network & Behavioural Authentication Observation Analyzer
 * Operates strictly within Manifest V3 non-blocking webRequest boundaries.
 * Never logs or persists sensitive Authorization or Set-Cookie values.
 */

import { AUTH_ENDPOINT_PATTERNS } from '../shared/constants.js';
import { normalizeOrigin } from '../shared/origin-utils.js';

const MAX_EVENTS_PER_ORIGIN = 40;

/**
 * In-memory ring buffer + persistent sanitized summary manager for MV3 network observations.
 */
export class NetworkObserver {
  /**
   * @param {import('../database/profile-repository.js').ProfileRepository} repository
   */
  constructor(repository) {
    this.repository = repository;
    this.cache = new Map();
  }

  /**
   * Classify URL pathname against known auth flow URL endpoints.
   *
   * @param {string} urlString
   * @returns {string|null}
   */
  static classifyEndpoint(urlString) {
    try {
      const parsed = new URL(urlString);
      const pathAndQuery = `${parsed.pathname}`;
      for (const rule of AUTH_ENDPOINT_PATTERNS) {
        if (rule.pattern.test(pathAndQuery)) {
          return rule.kind;
        }
      }
      return null;
    } catch {
      return null;
    }
  }

  /**
   * Ensure empty observation state structure for an origin.
   */
  createEmptyState(origin) {
    return {
      origin,
      authHeaderSchemes: [],
      csrfHeaders: [],
      responseAuthHeaders: [],
      setCookieHeaderObservedCount: 0,
      unauthorizedCount: 0,
      forbiddenCount: 0,
      loginEndpointHits: 0,
      logoutEndpointHits: 0,
      refreshEndpointHits: 0,
      oauthEndpointHits: 0,
      redirectTransitions: [],
      recentEvents: [],
      updatedAt: Date.now(),
    };
  }

  async loadState(origin) {
    const canonical = normalizeOrigin(origin);
    if (!canonical) return null;
    if (this.cache.has(canonical)) {
      return this.cache.get(canonical);
    }
    const stored = await this.repository?.getObservations(canonical);
    const state = stored || this.createEmptyState(canonical);
    this.cache.set(canonical, state);
    return state;
  }

  async persistState(origin, state) {
    const canonical = normalizeOrigin(origin);
    if (!canonical || !this.repository) return;
    state.updatedAt = Date.now();
    this.cache.set(canonical, state);
    await this.repository.saveObservations(canonical, state).catch(() => {});
  }

  pushEvent(state, event) {
    state.recentEvents = [event, ...(state.recentEvents || [])].slice(0, MAX_EVENTS_PER_ORIGIN);
  }

  /**
   * Record outgoing request header metadata (scheme/header name ONLY, zero values).
   */
  async recordRequestHeaders(details) {
    const origin = normalizeOrigin(details.initiator || details.url);
    const targetOrigin = normalizeOrigin(details.url);
    const bucketOrigin = targetOrigin || origin;
    if (!bucketOrigin) return;

    const state = await this.loadState(bucketOrigin);
    if (!state) return;

    let changed = false;
    for (const h of details.requestHeaders || []) {
      const nameLower = (h.name || '').toLowerCase();
      if (nameLower === 'authorization' && typeof h.value === 'string') {
        const scheme = (h.value.trim().split(/\s+/)[0] || 'Custom').replace(/[^a-zA-Z0-9_-]/g, '');
        if (scheme && !state.authHeaderSchemes.includes(scheme)) {
          state.authHeaderSchemes.push(scheme);
          changed = true;
        }
      }
      if (nameLower.includes('csrf') || nameLower.includes('xsrf')) {
        if (!state.csrfHeaders.includes(h.name)) {
          state.csrfHeaders.push(h.name);
          changed = true;
        }
      }
      if (nameLower === 'x-api-key' || nameLower === 'x-auth-token') {
        if (!state.authHeaderSchemes.includes(h.name)) {
          state.authHeaderSchemes.push(h.name);
          changed = true;
        }
      }
    }

    const endpointKind = NetworkObserver.classifyEndpoint(details.url);
    if (endpointKind) {
      changed = true;
      if (endpointKind === 'login') state.loginEndpointHits++;
      if (endpointKind === 'logout') state.logoutEndpointHits++;
      if (endpointKind === 'refresh') state.refreshEndpointHits++;
      if (endpointKind === 'oauth') state.oauthEndpointHits++;
      this.pushEvent(state, {
        ts: Date.now(),
        type: 'endpoint',
        kind: endpointKind,
        path: safePathOnly(details.url),
      });
    }

    if (changed) {
      await this.persistState(bucketOrigin, state);
    }
  }

  /**
   * Record response header names & auth status codes cleanly within MV3 limits.
   */
  async recordResponseHeaders(details) {
    const origin = normalizeOrigin(details.url);
    if (!origin) return;
    const state = await this.loadState(origin);
    if (!state) return;

    let changed = false;
    for (const h of details.responseHeaders || []) {
      const nameLower = (h.name || '').toLowerCase();
      if (nameLower === 'set-cookie') {
        state.setCookieHeaderObservedCount++;
        changed = true;
      }
      if (nameLower === 'www-authenticate') {
        if (!state.responseAuthHeaders.includes('WWW-Authenticate')) {
          state.responseAuthHeaders.push('WWW-Authenticate');
          changed = true;
        }
      }
      if (nameLower.includes('csrf') || nameLower.includes('xsrf')) {
        if (!state.csrfHeaders.includes(h.name)) {
          state.csrfHeaders.push(h.name);
          changed = true;
        }
      }
    }

    if (details.statusCode === 401) {
      state.unauthorizedCount++;
      changed = true;
      this.pushEvent(state, {
        ts: Date.now(),
        type: 'http_status',
        statusCode: 401,
        path: safePathOnly(details.url),
      });
    } else if (details.statusCode === 403) {
      state.forbiddenCount++;
      changed = true;
      this.pushEvent(state, {
        ts: Date.now(),
        type: 'http_status',
        statusCode: 403,
        path: safePathOnly(details.url),
      });
    }

    if (changed) {
      await this.persistState(origin, state);
    }
  }

  /**
   * Record redirect transitions (e.g. protected route -> /login or /login -> /dashboard).
   */
  async recordRedirect(details) {
    const fromOrigin = normalizeOrigin(details.url);
    if (!fromOrigin) return;

    const fromKind = NetworkObserver.classifyEndpoint(details.url);
    const toKind = NetworkObserver.classifyEndpoint(details.redirectUrl);
    const toPath = safePathOnly(details.redirectUrl);
    const fromPath = safePathOnly(details.url);

    if (fromKind || toKind || /dashboard|app|account|home|portal/i.test(toPath)) {
      const state = await this.loadState(fromOrigin);
      if (!state) return;

      const transition = {
        ts: Date.now(),
        fromPath,
        toPath,
        fromKind: fromKind || 'protected_or_page',
        toKind: toKind || (/dashboard|app|account|home|portal/i.test(toPath) ? 'authenticated_area' : 'other'),
        statusCode: details.statusCode,
      };
      state.redirectTransitions = [transition, ...(state.redirectTransitions || [])].slice(0, 15);
      this.pushEvent(state, { ts: Date.now(), type: 'redirect', ...transition });
      await this.persistState(fromOrigin, state);
    }
  }
}

/**
 * Pure summary synthesizer combining MV3 network observations and DOM behavioral signals.
 */
export function analyzeNetworkAndBehavior(networkState, domSignals) {
  const mechanisms = [];
  const state = networkState || {};

  if ((state.authHeaderSchemes || []).includes('Bearer')) {
    mechanisms.push('Bearer Authorization header');
  }
  if ((state.responseAuthHeaders || []).includes('WWW-Authenticate')) {
    mechanisms.push('HTTP WWW-Authenticate challenge');
  }
  if ((state.oauthEndpointHits || 0) > 0 || domSignals?.hasOAuthButtons) {
    mechanisms.push('OAuth / SSO federated flow cues');
  }
  if ((state.refreshEndpointHits || 0) > 0) {
    mechanisms.push('Token refresh endpoint requests');
  }
  if (domSignals?.hasWebAuthnHint) {
    mechanisms.push('WebAuthn / Passkey indicator');
  }

  const recent401 = (state.unauthorizedCount || 0) > 0;
  const recent403 = (state.forbiddenCount || 0) > 0;
  const loginRedirectSeen = (state.redirectTransitions || []).some((r) => r.toKind === 'login');
  const dashboardRedirectSeen = (state.redirectTransitions || []).some(
    (r) => r.fromKind === 'login' && r.toKind === 'authenticated_area'
  );

  return {
    observed: Boolean(networkState),
    authHeaderSchemes: state.authHeaderSchemes || [],
    csrfHeaders: state.csrfHeaders || [],
    responseAuthHeaders: state.responseAuthHeaders || [],
    setCookieHeaderObservedCount: state.setCookieHeaderObservedCount || 0,
    unauthorizedCount: state.unauthorizedCount || 0,
    forbiddenCount: state.forbiddenCount || 0,
    loginEndpointHits: state.loginEndpointHits || 0,
    logoutEndpointHits: state.logoutEndpointHits || 0,
    refreshEndpointHits: state.refreshEndpointHits || 0,
    oauthEndpointHits: state.oauthEndpointHits || 0,
    redirectTransitions: state.redirectTransitions || [],
    behavioralSummary: {
      hasLoginForm: Boolean(domSignals?.hasPasswordField),
      hasLogoutControl: Boolean(domSignals?.hasLogoutControl),
      hasAuthenticatedUiCues: Boolean(domSignals?.hasUserIndicator),
      hasMfaOrCaptchaCue: Boolean(domSignals?.hasMfaCue || domSignals?.hasCaptchaCue),
      loginRedirectSeen,
      dashboardRedirectSeen,
      recent401,
      recent403,
    },
    mv3Limitations: [
      'Uses passive Manifest V3 chrome.webRequest observation only (non-blocking).',
      'Request/response bodies are never read; Chrome may omit protected Set-Cookie or sensitive headers unless exposed in headers list.',
      'Only observes origins where user granted optional host permission.',
    ],
    detectedMechanisms: mechanisms,
  };
}

function safePathOnly(urlString) {
  try {
    return new URL(urlString).pathname || '/';
  } catch {
    return '/';
  }
}

