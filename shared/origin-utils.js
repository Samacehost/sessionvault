/**
 * Strict Origin, Domain & Cookie Scope Utilities
 * Enforces RFC 6265 domain matching and prevents cross-origin leakage.
 */

/**
 * Normalize a URL or origin string into canonical scheme + host + optional port.
 * Accepts only http: and https: schemes.
 *
 * @param {string} input
 * @returns {string|null}
 */
export function normalizeOrigin(input) {
  if (!input || typeof input !== 'string') return null;
  try {
    const parsed = new URL(input.trim());
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return null;
    }
    if (!parsed.hostname) return null;
    return parsed.origin.toLowerCase();
  } catch {
    return null;
  }
}

/**
 * Extract hostname from a valid URL or origin.
 *
 * @param {string} urlOrOrigin
 * @returns {string|null}
 */
export function extractDomain(urlOrOrigin) {
  const origin = normalizeOrigin(urlOrOrigin);
  if (!origin) return null;
  try {
    return new URL(origin).hostname.toLowerCase();
  } catch {
    return null;
  }
}

/**
 * Check if URL is inspectable by SessionVault (http/https public or localhost web pages).
 *
 * @param {string} url
 * @returns {boolean}
 */
export function isInspectableUrl(url) {
  return normalizeOrigin(url) !== null;
}

/**
 * Convert an origin into Chrome optional_host_permissions origin pattern.
 * Uses strict origin match rather than wildcard subdomains by default.
 *
 * @param {string} origin
 * @param {boolean} includeSubdomains
 * @returns {string|null}
 */
export function originToHostPattern(origin, includeSubdomains = false) {
  const canonical = normalizeOrigin(origin);
  if (!canonical) return null;
  const parsed = new URL(canonical);
  // Chrome match patterns strictly disallow ports; always use hostname without port.
  if (includeSubdomains && parsed.hostname !== 'localhost' && !/^\d{1,3}(\.\d{1,3}){3}$/.test(parsed.hostname)) {
    return `${parsed.protocol}//*.${parsed.hostname}/*`;
  }
  return `${parsed.protocol}//${parsed.hostname}/*`;
}

/**
 * Derive registrable domain hint so parent-domain cookies (e.g. `.google.com`
 * while visiting `mail.google.com`, or `.example.co.uk` while visiting `app.example.co.uk`)
 * are covered accurately without requesting overly broad multi-part public suffixes.
 *
 * @param {string} hostname
 * @returns {string}
 */
export function getRegistrableDomain(hostname) {
  const host = String(hostname || '').toLowerCase().replace(/\.$/, '');
  if (!host || host === 'localhost' || /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(':')) {
    return host;
  }
  const parts = host.split('.');
  if (parts.length <= 2) return host;

  const last = parts[parts.length - 1];
  const secondLast = parts[parts.length - 2];
  const multiLabelSlds = new Set(['co', 'com', 'net', 'org', 'gov', 'edu', 'ac', 'mil']);
  if (last.length === 2 && multiLabelSlds.has(secondLast) && parts.length >= 3) {
    return parts.slice(-3).join('.');
  }
  return parts.slice(-2).join('.');
}

/**
 * Build Chrome optional_host_permissions origin patterns covering exact host +
 * parent domain cookies + http/https cookie flags cleanly.
 *
 * @param {string} origin
 * @returns {string[]}
 */
export function originToPermissionPatterns(origin) {
  const canonical = normalizeOrigin(origin);
  if (!canonical) return [];
  const parsed = new URL(canonical);
  const host = parsed.hostname.toLowerCase();
  const patterns = new Set([
    `${parsed.protocol}//${host}/*`,
  ]);

  if (host === 'localhost' || /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(':')) {
    patterns.add(`https://${host}/*`);
    patterns.add(`http://${host}/*`);
    return Array.from(patterns);
  }

  const regDomain = getRegistrableDomain(host);
  patterns.add(`https://*.${regDomain}/*`);
  patterns.add(`http://*.${regDomain}/*`);
  return Array.from(patterns);
}

/**
 * Validate whether a cookie domain safely domain-matches a target hostname per RFC 6265.
 * Prevents partial-label bypasses (e.g. `evil-example.com` must NOT match `example.com`).
 *
 * @param {string} cookieDomain Raw cookie.domain (may begin with `.`)
 * @param {string} targetHostname Canonical target hostname
 * @param {boolean} hostOnly Cookie hostOnly flag
 * @returns {boolean}
 */
export function cookieDomainMatchesHost(cookieDomain, targetHostname, hostOnly = false) {
  if (!cookieDomain || !targetHostname) return false;
  const host = targetHostname.toLowerCase().replace(/\.$/, '');
  const cleanCookieDomain = cookieDomain.toLowerCase().replace(/^\./, '').replace(/\.$/, '');

  if (!cleanCookieDomain) return false;

  if (hostOnly || !cookieDomain.startsWith('.')) {
    // Host-only cookies require exact match; even non-dotted domain must match when hostOnly=true
    if (hostOnly) {
      return host === cleanCookieDomain;
    }
  }

  if (host === cleanCookieDomain) {
    return true;
  }

  // Subdomain suffix check on label boundary: host ends with `.cleanCookieDomain`
  // Only valid when target is not an IP address
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(':')) {
    return false;
  }

  return host.endsWith(`.${cleanCookieDomain}`);
}

/**
 * Verify whether a Chrome cookie belongs to and applies to a canonical origin.
 * Enforces scheme (Secure requires https:), domain boundary, and expiration check option.
 *
 * @param {object} cookie
 * @param {string} origin
 * @returns {boolean}
 */
export function cookieAppliesToOrigin(cookie, origin) {
  const canonical = normalizeOrigin(origin);
  if (!canonical || !cookie || !cookie.name) return false;

  const parsed = new URL(canonical);
  if (cookie.secure && parsed.protocol !== 'https:') {
    return false;
  }

  return cookieDomainMatchesHost(cookie.domain, parsed.hostname, Boolean(cookie.hostOnly));
}

/**
 * Check if two origins are strictly identical.
 *
 * @param {string} a
 * @param {string} b
 * @returns {boolean}
 */
export function isSameOrigin(a, b) {
  const na = normalizeOrigin(a);
  const nb = normalizeOrigin(b);
  return Boolean(na && nb && na === nb);
}

/**
 * Construct canonical URL to pass to `chrome.cookies.set` for a saved cookie + target origin.
 * Respects Secure attribute and cookie domain/path scoping.
 *
 * @param {object} cookie
 * @param {string} origin
 * @returns {string|null}
 */
export function buildCookieRestoreUrl(cookie, origin) {
  const canonical = normalizeOrigin(origin);
  if (!canonical || !cookie) return null;
  const target = new URL(canonical);

  if (cookie.secure && target.protocol !== 'https:') {
    return null;
  }

  const host = cookie.hostOnly
    ? target.hostname
    : (cookieDomainMatchesHost(cookie.domain, target.hostname, false)
        ? target.hostname
        : null);

  if (!host) return null;

  const portPart = target.port ? `:${target.port}` : '';
  const path = (typeof cookie.path === 'string' && cookie.path.startsWith('/')) ? cookie.path : '/';
  const scheme = cookie.secure ? 'https:' : target.protocol;
  return `${scheme}//${host}${portPart}${path}`;
}

/**
 * Construct canonical cookie `url` property matching standard Chrome cookie JSON exports.
 *
 * @param {object} cookie
 * @param {string} [origin]
 * @returns {string}
 */
export function buildCookieExportUrl(cookie, origin = '') {
  const cleanHost = String(cookie?.domain || '').trim().replace(/^\./, '').toLowerCase();
  const originParsed = origin ? (() => { try { return new URL(origin); } catch { return null; } })() : null;
  const host = cleanHost || originParsed?.hostname || '';
  if (!host) return '';

  const scheme = cookie.secure ? 'https:' : 'http:';
  const portPart = (originParsed && originParsed.hostname.toLowerCase() === host && originParsed.port)
    ? `:${originParsed.port}`
    : '';
  const path = (typeof cookie.path === 'string' && cookie.path.startsWith('/')) ? cookie.path : '/';
  return `${scheme}//${host}${portPart}${path}`;
}

/**
 * Derive canonical origin string from an imported/saved Chrome cookie object.
 *
 * @param {object} cookie
 * @returns {string|null}
 */
export function deriveOriginFromCookie(cookie) {
  if (!cookie || typeof cookie !== 'object') return null;
  if (cookie.url) {
    const fromUrl = normalizeOrigin(cookie.url);
    if (fromUrl) return fromUrl;
  }
  const cleanHost = String(cookie.domain || '').trim().replace(/^\./, '').toLowerCase();
  if (!cleanHost) return null;
  const scheme = cookie.secure ? 'https:' : 'http:';
  return normalizeOrigin(`${scheme}://${cleanHost}`);
}

