/**
 * Safe State, Entropy & Structural Redaction Helpers
 * Guarantees sensitive secret values are never logged or persisted in metadata.
 */

/**
 * Compute Shannon entropy (bits per character) of a string in memory.
 * Useful to differentiate short preferences ("dark", "en-US") from random tokens.
 *
 * @param {string} str
 * @returns {number}
 */
export function shannonEntropy(str) {
  if (!str || typeof str !== 'string' || str.length === 0) return 0;
  const freq = new Map();
  for (let i = 0; i < str.length; i++) {
    const ch = str[i];
    freq.set(ch, (freq.get(ch) || 0) + 1);
  }
  let entropy = 0;
  const len = str.length;
  for (const count of freq.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return Number(entropy.toFixed(2));
}

/**
 * Decode base64url string safely into UTF-8 text.
 *
 * @param {string} segment
 * @returns {string|null}
 */
function decodeBase64Url(segment) {
  try {
    const padded = segment.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(segment.length / 4) * 4, '=');
    const binary = atob(padded);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return new TextDecoder().decode(bytes);
  } catch {
    return null;
  }
}

/**
 * Inspect whether a value matches standard JWT structure (`header.payload.signature`).
 * Extracts ONLY non-sensitive structural metadata (alg, typ, exp, iat, claim key names).
 * NEVER returns or stores raw JWT text or sensitive claim values.
 *
 * @param {string} rawValue
 * @returns {object|null}
 */
export function inspectJwtMetadata(rawValue) {
  if (!rawValue || typeof rawValue !== 'string') return null;
  const trimmed = rawValue.trim().replace(/^Bearer\s+/i, '');
  const parts = trimmed.split('.');
  if (parts.length !== 3) return null;
  if (!parts.every((p) => /^[A-Za-z0-9_-]{2,}$/.test(p))) return null;

  const headerText = decodeBase64Url(parts[0]);
  const payloadText = decodeBase64Url(parts[1]);
  if (!headerText || !payloadText) return null;

  try {
    const header = JSON.parse(headerText);
    const payload = JSON.parse(payloadText);
    if (!header || typeof header !== 'object' || !payload || typeof payload !== 'object') {
      return null;
    }
    if (!header.alg && !header.typ) return null;

    const nowSec = Math.floor(Date.now() / 1000);
    const exp = typeof payload.exp === 'number' ? payload.exp : null;
    const iat = typeof payload.iat === 'number' ? payload.iat : null;
    const nbf = typeof payload.nbf === 'number' ? payload.nbf : null;

    return {
      isJwt: true,
      alg: typeof header.alg === 'string' ? header.alg : 'unknown',
      typ: typeof header.typ === 'string' ? header.typ : 'JWT',
      hasExpiration: exp !== null,
      exp: exp,
      iat: iat,
      nbf: nbf,
      isExpired: exp !== null ? exp <= nowSec : false,
      ttlSeconds: exp !== null ? Math.max(0, exp - nowSec) : null,
      claimKeys: Object.keys(payload).slice(0, 20),
    };
  } catch {
    return null;
  }
}

/**
 * Classify structural shape of a string ephemerally in memory without returning its value.
 *
 * @param {string} value
 * @returns {object}
 */
export function inspectValueStructure(value) {
  if (typeof value !== 'string') {
    return { length: 0, entropy: 0, shape: 'empty', jwt: null };
  }
  const len = value.length;
  const entropy = shannonEntropy(value.slice(0, 512));
  const jwt = inspectJwtMetadata(value);

  if (jwt) {
    return { length: len, entropy, shape: 'jwt', jwt };
  }

  let shape = 'opaque';
  if (len === 0) shape = 'empty';
  else if (/^s:[A-Za-z0-9+/=_-]+\.[A-Za-z0-9+/=_-]+/.test(value)) shape = 'express_signed';
  else if (/^eyJ[A-Za-z0-9+/=_-]+$/.test(value)) shape = 'base64_json';
  else if (/^[a-f0-9]{24,128}$/i.test(value)) shape = 'hex_token';
  else if (/^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(value)) shape = 'uuid';
  else if (/^[A-Za-z0-9._~+/-]{24,}={0,2}$/.test(value) && entropy >= 3.2) shape = 'high_entropy_token';
  else if (len < 16 && /^[a-z0-9_.-]+$/i.test(value)) shape = 'short_scalar';
  else if (value.startsWith('{') || value.startsWith('[')) {
    try {
      const parsed = JSON.parse(value);
      const keys = parsed && typeof parsed === 'object' ? Object.keys(parsed) : [];
      shape = 'json_object';
      return {
        length: len,
        entropy,
        shape,
        jsonKeys: keys.slice(0, 20),
        jwt: findNestedJwt(parsed),
      };
    } catch {
      shape = 'opaque';
    }
  }

  return { length: len, entropy, shape, jwt: null };
}

/**
 * Inspect nested JSON objects (max depth 3) for JWT values without storing values.
 *
 * @param {unknown} obj
 * @param {number} depth
 * @returns {object|null}
 */
function findNestedJwt(obj, depth = 0) {
  if (depth > 3 || !obj || typeof obj !== 'object') return null;
  for (const [key, val] of Object.entries(obj)) {
    if (typeof val === 'string') {
      const jwt = inspectJwtMetadata(val);
      if (jwt) {
        return { ...jwt, nestedKey: key };
      }
    } else if (val && typeof val === 'object') {
      const nested = findNestedJwt(val, depth + 1);
      if (nested) return nested;
    }
  }
  return null;
}

/**
 * Format duration or expiration timestamp cleanly for UI display.
 *
 * @param {number|null|undefined} epochMs
 * @returns {string}
 */
export function formatRelativeTime(epochMs) {
  if (!epochMs || !Number.isFinite(epochMs)) return 'Never';
  const diff = Date.now() - epochMs;
  const abs = Math.abs(diff);
  const future = diff < 0;

  if (abs < 60_000) return future ? 'in < 1m' : 'Just now';
  const mins = Math.floor(abs / 60_000);
  if (mins < 60) return future ? `in ${mins}m` : `${mins}m ago`;
  const hrs = Math.floor(mins / 60);
  if (hrs < 48) return future ? `in ${hrs}h` : `${hrs}h ago`;
  const days = Math.floor(hrs / 24);
  return future ? `in ${days}d` : `${days}d ago`;
}

/**
 * Redact any accidental bearer/token strings from error/diagnostic descriptions.
 *
 * @param {string} message
 * @returns {string}
 */
export function sanitizeLogMessage(message) {
  if (!message || typeof message !== 'string') return '';
  return message
    .replace(/Bearer\s+[A-Za-z0-9\-._~+/]+=*/gi, 'Bearer [REDACTED]')
    .replace(/eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}/g, '[JWT_REDACTED]');
}

