/**
 * Cookie Authentication & Metadata Analyzer
 * Inspects Chrome cookies using multi-factor evidence (never assuming auth by name alone).
 */

import {
  ANTIBOT_COOKIE_PATTERNS,
  CSRF_COOKIE_PATTERNS,
  KNOWN_SESSION_COOKIE_PATTERNS,
  NOISE_COOKIE_PATTERNS,
} from '../shared/constants.js';
import { cookieAppliesToOrigin } from '../shared/origin-utils.js';
import { inspectValueStructure } from '../shared/state-helpers.js';

/**
 * Evaluate restoration compatibility constraints for a single cookie on a target origin.
 *
 * @param {object} cookie
 * @param {string} targetOrigin
 * @returns {{ supported: boolean, reason: string, warnings: string[] }}
 */
export function assessCookieRestorability(cookie, targetOrigin) {
  const warnings = [];
  const parsed = new URL(targetOrigin);
  const nowSec = Date.now() / 1000;

  if (!cookieAppliesToOrigin(cookie, targetOrigin)) {
    return {
      supported: false,
      reason: 'Domain or scheme scope mismatch for target origin.',
      warnings,
    };
  }

  if (cookie.secure && parsed.protocol !== 'https:') {
    return {
      supported: false,
      reason: 'Secure cookie cannot be restored over non-HTTPS origin.',
      warnings,
    };
  }

  if (cookie.name.startsWith('__Host-')) {
    if (!cookie.secure || cookie.path !== '/' || !cookie.hostOnly) {
      return {
        supported: false,
        reason: '__Host- prefix constraint violated (must be Secure, host-only, Path=/).',
        warnings,
      };
    }
  }

  if (cookie.name.startsWith('__Secure-') && !cookie.secure) {
    return {
      supported: false,
      reason: '__Secure- prefix constraint requires Secure=true.',
      warnings,
    };
  }

  if (String(cookie.sameSite || '').toLowerCase() === 'no_restriction' && !cookie.secure) {
    return {
      supported: false,
      reason: 'SameSite=None requires Secure=true.',
      warnings,
    };
  }

  if (!cookie.session && typeof cookie.expirationDate === 'number' && cookie.expirationDate <= nowSec) {
    return {
      supported: false,
      reason: 'Cookie expiration timestamp has already passed.',
      warnings,
    };
  }

  if (ANTIBOT_COOKIE_PATTERNS.some((re) => re.test(cookie.name))) {
    warnings.push('Anti-bot/edge challenge cookies are often bound to TLS/IP/browser state and may reject replay.');
  }

  if (cookie.session) {
    warnings.push('Session-scoped cookie: expires when browser session terminates unless re-hydrated by SessionVault.');
  }

  if (cookie.httpOnly) {
    warnings.push('HttpOnly cookie: captured & restored via privileged Chrome Cookies API (inaccessible to page JS).');
  }

  return {
    supported: true,
    reason: 'Preservation and Chrome Cookies API restoration supported.',
    warnings,
  };
}

/**
 * Analyze all cookies scoped to an origin without retaining raw cookie values in output.
 *
 * @param {object[]} cookies
 * @param {string} targetOrigin
 * @returns {object}
 */
export function analyzeCookies(cookies, targetOrigin) {
  const nowSec = Math.floor(Date.now() / 1000);
  const items = [];
  const detectedMechanisms = new Set();

  for (const cookie of cookies || []) {
    if (!cookieAppliesToOrigin(cookie, targetOrigin)) {
      continue;
    }

    const structure = inspectValueStructure(cookie.value || '');
    const isNoiseName = NOISE_COOKIE_PATTERNS.some((re) => re.test(cookie.name));
    const isCsrfName = CSRF_COOKIE_PATTERNS.some((re) => re.test(cookie.name));
    const isAntiBot = ANTIBOT_COOKIE_PATTERNS.some((re) => re.test(cookie.name));

    let matchedSignature = null;
    for (const sig of KNOWN_SESSION_COOKIE_PATTERNS) {
      if (sig.pattern.test(cookie.name)) {
        matchedSignature = sig;
        break;
      }
    }

    // Weighted evidence model: never judge by cookie name alone
    let score = 0;
    const evidence = [];

    if (matchedSignature) {
      score += matchedSignature.weight;
      evidence.push(`Matches ${matchedSignature.label} naming hint`);
    }

    if (cookie.httpOnly) {
      score += 24;
      evidence.push('HttpOnly flag prevents client-script tampering');
    }

    if (cookie.secure) {
      score += 10;
      evidence.push('Secure attribute restricts transport to HTTPS');
    }

    if (cookie.hostOnly || cookie.name.startsWith('__Host-') || cookie.name.startsWith('__Secure-')) {
      score += 12;
      evidence.push('Tightly scoped origin prefix or host-only binding');
    }

    if (String(cookie.sameSite || '').toLowerCase() === 'strict') {
      score += 10;
      evidence.push('SameSite=Strict');
    } else if (String(cookie.sameSite || '').toLowerCase() === 'lax') {
      score += 6;
      evidence.push('SameSite=Lax');
    }

    if (structure.jwt) {
      score += 34;
      evidence.push(`Contains structured JWT payload (alg=${structure.jwt.alg})`);
    } else if (structure.shape === 'express_signed' || structure.shape === 'base64_json') {
      score += 20;
      evidence.push(`Structured signed/encoded payload (${structure.shape})`);
    } else if (structure.shape === 'high_entropy_token' || structure.shape === 'hex_token' || structure.shape === 'uuid') {
      score += 18;
      evidence.push(`High-entropy identifier (${structure.length} chars, H=${structure.entropy})`);
    } else if (structure.shape === 'short_scalar' && !cookie.httpOnly) {
      score -= 22;
      evidence.push('Low-entropy scalar value without HttpOnly suggests UI/preference state');
    }

    if (isNoiseName) {
      score -= 40;
      evidence.push('Known analytics, telemetry, or consent cookie pattern');
    }

    if (isAntiBot) {
      score -= 20;
      evidence.push('Edge anti-bot verification cookie (not primary user auth)');
    }

    if (isCsrfName) {
      evidence.push('Matches anti-CSRF token cookie convention');
    }

    score = Math.max(0, Math.min(100, score));

    let category = 'functional';
    if (isAntiBot) category = 'antibot';
    else if (isCsrfName) category = 'csrf';
    else if (isNoiseName && score < 35) category = 'telemetry_or_pref';
    else if (matchedSignature?.category === 'refresh_token' && score >= 35) category = 'refresh_token';
    else if ((matchedSignature?.category === 'token_cookie' || structure.jwt) && score >= 40) category = 'jwt_or_token_cookie';
    else if (score >= 48) category = 'session_auth';
    else if (score >= 30) category = 'candidate_auth';

    const isLikelyAuth = category === 'session_auth' || category === 'jwt_or_token_cookie' || category === 'refresh_token';

    let confidence = 'Low';
    if (score >= 70) confidence = 'High';
    else if (score >= 45) confidence = 'Medium';

    if (isLikelyAuth) {
      if (matchedSignature) detectedMechanisms.add(matchedSignature.label);
      else if (structure.jwt) detectedMechanisms.add('JWT authentication cookie');
      else detectedMechanisms.add('HttpOnly/high-entropy session cookie');
    }

    if (category === 'csrf') {
      detectedMechanisms.add('CSRF token cookie');
    }

    const compat = assessCookieRestorability(cookie, targetOrigin);

    const ttlSeconds = (!cookie.session && typeof cookie.expirationDate === 'number')
      ? Math.max(0, Math.round(cookie.expirationDate - nowSec))
      : null;

    items.push({
      name: cookie.name,
      category,
      isLikelyAuth,
      isCsrf: category === 'csrf',
      isAntiBot,
      score,
      confidence,
      evidence,
      metadata: {
        domain: cookie.domain,
        path: cookie.path || '/',
        hostOnly: Boolean(cookie.hostOnly),
        httpOnly: Boolean(cookie.httpOnly),
        secure: Boolean(cookie.secure),
        sameSite: cookie.sameSite || 'unspecified',
        sessionBased: Boolean(cookie.session),
        expirationDate: cookie.session ? null : (cookie.expirationDate ?? null),
        ttlSeconds,
        valueShape: structure.shape,
        valueLength: structure.length,
        entropy: structure.entropy,
        jwtSummary: structure.jwt || null,
      },
      restorationCompatibility: compat,
    });
  }

  // Sort auth cookies first, then CSRF, then rest by score
  items.sort((a, b) => {
    if (a.isLikelyAuth !== b.isLikelyAuth) return a.isLikelyAuth ? -1 : 1;
    if (a.isCsrf !== b.isCsrf) return a.isCsrf ? -1 : 1;
    return b.score - a.score;
  });

  const authCookies = items.filter((c) => c.isLikelyAuth);
  const candidateCookies = items.filter((c) => c.category === 'candidate_auth');

  return {
    totalCookies: items.length,
    authCookieCount: authCookies.length,
    candidateCookieCount: candidateCookies.length,
    hasHttpOnlyAuth: authCookies.some((c) => c.metadata.httpOnly),
    hasSecureAuth: authCookies.some((c) => c.metadata.secure),
    hasSessionOnlyAuth: authCookies.some((c) => c.metadata.sessionBased),
    hasPersistentAuth: authCookies.some((c) => !c.metadata.sessionBased),
    hasRefreshCookie: authCookies.some((c) => c.category === 'refresh_token'),
    hasJwtCookie: authCookies.some((c) => Boolean(c.metadata.jwtSummary)),
    detectedMechanisms: Array.from(detectedMechanisms),
    cookies: items,
  };
}

