/**
 * Optional Host Permission Manager
 * Enforces least-privilege access: sites are inspected or managed ONLY after user consent.
 * Note: `requestOriginPermission` should be invoked directly from a UI user gesture.
 */

import {
  getRegistrableDomain,
  normalizeOrigin,
  originToHostPattern,
  originToPermissionPatterns,
} from '../shared/origin-utils.js';

/**
 * Check whether the extension currently holds permission for an origin and its parent domain cookies.
 *
 * @param {string} urlOrOrigin
 * @param {object} [chromeApi]
 * @returns {Promise<boolean>}
 */
export async function hasOriginPermission(urlOrOrigin, chromeApi = globalThis.chrome) {
  const origin = normalizeOrigin(urlOrOrigin);
  if (!origin || !chromeApi?.permissions?.contains) return false;
  const parsed = new URL(origin);
  const regDomain = getRegistrableDomain(parsed.hostname);
  const patterns = new Set([originToHostPattern(origin, false)]);
  if (regDomain && regDomain !== parsed.hostname && parsed.hostname !== 'localhost') {
    patterns.add(`${parsed.protocol}//*.${regDomain}/*`);
  }
  try {
    return await chromeApi.permissions.contains({ origins: Array.from(patterns) });
  } catch {
    return false;
  }
}

/**
 * Request optional host permission for a canonical origin (must be triggered by UI gesture).
 * Includes parent registrable domain pattern so Chrome Cookies API can access
 * both host cookies and leading-dot parent-domain auth cookies cleanly.
 *
 * @param {string} urlOrOrigin
 * @param {{ includeSubdomains?: boolean }} [options]
 * @param {object} [chromeApi]
 * @returns {Promise<{ granted: boolean, origin: string, pattern: string, patterns: string[] }>}
 */
export async function requestOriginPermission(urlOrOrigin, options = {}, chromeApi = globalThis.chrome) {
  const origin = normalizeOrigin(urlOrOrigin);
  if (!origin) {
    throw new Error('Cannot request permission for an unsupported or invalid URL.');
  }
  if (!chromeApi?.permissions?.request) {
    throw new Error('Chrome permissions API unavailable.');
  }

  const patterns = options.includeSubdomains === false
    ? [originToHostPattern(origin, false)]
    : originToPermissionPatterns(origin);
  const exactPattern = originToHostPattern(origin, false);

  const already = await chromeApi.permissions.contains({ origins: patterns }).catch(() => false);
  if (already) {
    return { granted: true, origin, pattern: exactPattern, patterns };
  }

  let granted = await chromeApi.permissions.request({ origins: patterns });
  // Fallback check: even if user holds exact host permission without http/wildcard
  if (!granted) {
    granted = await chromeApi.permissions.contains({ origins: [exactPattern] }).catch(() => false);
  }
  return { granted: Boolean(granted), origin, pattern: exactPattern, patterns };
}

/**
 * Request optional host permissions for multiple origins in a single user gesture.
 *
 * @param {string[]} origins
 * @param {object} [chromeApi]
 * @returns {Promise<{ granted: boolean, patterns: string[] }>}
 */
export async function requestMultipleOriginPermissions(origins = [], chromeApi = globalThis.chrome) {
  if (!chromeApi?.permissions?.request) {
    throw new Error('Chrome permissions API unavailable.');
  }
  const allPatterns = new Set();
  for (const o of origins) {
    for (const p of originToPermissionPatterns(o)) {
      allPatterns.add(p);
    }
  }
  const patternList = Array.from(allPatterns);
  if (patternList.length === 0) {
    return { granted: false, patterns: [] };
  }
  const already = await chromeApi.permissions.contains({ origins: patternList }).catch(() => false);
  if (already) {
    return { granted: true, patterns: patternList };
  }
  const granted = await chromeApi.permissions.request({ origins: patternList });
  return { granted: Boolean(granted), patterns: patternList };
}

/**
 * Revoke optional host permission for an origin or pattern.
 *
 * @param {string} patternOrOrigin
 * @param {object} [chromeApi]
 * @returns {Promise<boolean>}
 */
export async function revokeOriginPermission(patternOrOrigin, chromeApi = globalThis.chrome) {
  if (!chromeApi?.permissions?.remove) return false;
  const pattern = patternOrOrigin.includes('*')
    ? patternOrOrigin
    : originToHostPattern(patternOrOrigin, false);
  if (!pattern) return false;
  try {
    return await chromeApi.permissions.remove({ origins: [pattern] });
  } catch {
    return false;
  }
}

/**
 * List all currently granted optional host origin patterns.
 *
 * @param {object} [chromeApi]
 * @returns {Promise<string[]>}
 */
export async function listGrantedOrigins(chromeApi = globalThis.chrome) {
  if (!chromeApi?.permissions?.getAll) return [];
  try {
    const all = await chromeApi.permissions.getAll();
    return Array.isArray(all?.origins) ? all.origins : [];
  } catch {
    return [];
  }
}
