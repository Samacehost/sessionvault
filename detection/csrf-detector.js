/**
 * CSRF Protection Detector
 * Identifies cookie, DOM meta/hidden-input, and HTTP header CSRF defenses.
 * Explicitly flags that restored CSRF tokens are not guaranteed to remain valid.
 */

import { CSRF_COOKIE_PATTERNS } from '../shared/constants.js';

/**
 * @param {object} cookieAnalysis
 * @param {object|null} domSignals
 * @param {object|null} networkAnalysis
 * @returns {object}
 */
export function analyzeCsrf(cookieAnalysis, domSignals, networkAnalysis) {
  const markers = [];

  for (const c of cookieAnalysis?.cookies || []) {
    if (c.isCsrf || CSRF_COOKIE_PATTERNS.some((re) => re.test(c.name))) {
      markers.push({
        source: 'cookie',
        name: c.name,
        httpOnly: c.metadata.httpOnly,
        sameSite: c.metadata.sameSite,
      });
    }
  }

  for (const metaName of domSignals?.csrfMetaNames || []) {
    markers.push({
      source: 'meta_tag',
      name: metaName,
    });
  }

  for (const fieldName of domSignals?.csrfInputNames || []) {
    markers.push({
      source: 'form_input',
      name: fieldName,
    });
  }

  for (const headerName of networkAnalysis?.csrfHeaders || []) {
    markers.push({
      source: 'http_header',
      name: headerName,
    });
  }

  const present = markers.length > 0;

  return {
    present,
    markers,
    restorationGuaranteed: false,
    advisory: present
      ? 'CSRF protection detected. Previously captured CSRF tokens may be session/request-bound and often require reloading or fetching a new page after session restoration.'
      : 'No explicit CSRF token cookies, meta tags, hidden fields, or headers were observed.',
    detectedMechanisms: present ? ['CSRF protection'] : [],
  };
}

