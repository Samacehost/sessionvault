/**
 * SessionVault Shared Constants & Taxonomies
 * Deterministic rules, status taxonomies, and security boundaries.
 */

export const PROFILE_STATUSES = Object.freeze({
  DETECTED: 'detected',
  PRESERVATION_SUPPORTED: 'preservation_supported',
  PRESERVATION_UNSUPPORTED: 'preservation_unsupported',
  RESTORATION_ATTEMPTED: 'restoration_attempted',
  RESTORATION_VERIFIED: 'restoration_verified',
  SESSION_EXPIRED_OR_REVOKED: 'session_expired_or_revoked',
  UNKNOWN: 'unknown',
});

export const PROFILE_STATUS_LABELS = Object.freeze({
  [PROFILE_STATUSES.DETECTED]: 'Detected',
  [PROFILE_STATUSES.PRESERVATION_SUPPORTED]: 'Preservation supported',
  [PROFILE_STATUSES.PRESERVATION_UNSUPPORTED]: 'Preservation unsupported',
  [PROFILE_STATUSES.RESTORATION_ATTEMPTED]: 'Restoration attempted',
  [PROFILE_STATUSES.RESTORATION_VERIFIED]: 'Restoration verified',
  [PROFILE_STATUSES.SESSION_EXPIRED_OR_REVOKED]: 'Session expired or revoked',
  [PROFILE_STATUSES.UNKNOWN]: 'Unknown',
});

export const RESTORATION_RESULTS = Object.freeze({
  SUCCESSFULLY_RESTORED: 'successfully_restored',
  PARTIALLY_RESTORED: 'partially_restored',
  SESSION_EXPIRED: 'session_expired',
  SESSION_REVOKED: 'session_revoked',
  REQUIRES_USER_INTERVENTION: 'requires_user_intervention',
  RESTORATION_UNSUPPORTED: 'restoration_unsupported',
});

export const RESTORATION_RESULT_LABELS = Object.freeze({
  [RESTORATION_RESULTS.SUCCESSFULLY_RESTORED]: 'Successfully restored',
  [RESTORATION_RESULTS.PARTIALLY_RESTORED]: 'Partially restored',
  [RESTORATION_RESULTS.SESSION_EXPIRED]: 'Session expired',
  [RESTORATION_RESULTS.SESSION_REVOKED]: 'Session revoked',
  [RESTORATION_RESULTS.REQUIRES_USER_INTERVENTION]: 'Authentication requires user intervention',
  [RESTORATION_RESULTS.RESTORATION_UNSUPPORTED]: 'Restoration unsupported',
});

export const ASSESSMENT_LEVELS = Object.freeze({
  RESTORABLE: 'Restorable',
  PARTIALLY_RESTORABLE: 'Partially restorable',
  LIMITED: 'Limited / Unlikely',
  UNSUPPORTED: 'Restoration unsupported',
  UNKNOWN: 'Unknown',
});

/**
 * Known cookie signatures used strictly as weighted hints alongside
 * security attributes, entropy, and contextual behavioral evidence.
 */
export const KNOWN_SESSION_COOKIE_PATTERNS = Object.freeze([
  { pattern: /^PHPSESSID$/i, label: 'PHP session cookie', weight: 32 },
  { pattern: /^JSESSIONID$/i, label: 'Java Servlet session cookie', weight: 32 },
  { pattern: /^ASP\.NET_SessionId$/i, label: 'ASP.NET session cookie', weight: 32 },
  { pattern: /^\.AspNetCore\.(Session|Cookies|Identity\.Application)/i, label: 'ASP.NET Core auth/session cookie', weight: 35 },
  { pattern: /^laravel_session$/i, label: 'Laravel session cookie', weight: 32 },
  { pattern: /^connect\.sid$/i, label: 'Express/Node session cookie', weight: 32 },
  { pattern: /^rack\.session$/i, label: 'Ruby Rack session cookie', weight: 30 },
  { pattern: /^sessionid$/i, label: 'Django/Web session cookie', weight: 28 },
  { pattern: /^(__Host-|__Secure-)?next-auth\.session-token(\.\d+)?$/i, label: 'NextAuth session cookie', weight: 36 },
  { pattern: /^(__Host-|__Secure-)?authjs\.session-token(\.\d+)?$/i, label: 'Auth.js session cookie', weight: 36 },
  { pattern: /^sb-[a-z0-9-]+-auth-token(\.\d+)?$/i, label: 'Supabase auth cookie', weight: 34 },
  { pattern: /^refresh[-_.]?token$/i, label: 'Refresh token cookie', weight: 32, category: 'refresh_token' },
  { pattern: /^(access[-_.]?token|id[-_.]?token|jwt|bearer[-_.]?token)$/i, label: 'Token cookie', weight: 30, category: 'token_cookie' },
  { pattern: /^remember[-_.]?(me|web|token|user)/i, label: 'Persistent remember-me token cookie', weight: 28 },
  { pattern: /(sess|sid|auth|sso|logged[_-]?in|user_session|account_session)/i, label: 'Custom session/auth cookie', weight: 18 },
]);

export const CSRF_COOKIE_PATTERNS = Object.freeze([
  /^XSRF-TOKEN$/i,
  /^csrftoken$/i,
  /^_csrf$/i,
  /^csrf[-_]?token$/i,
  /^__Host-csrf/i,
  /^__Secure-csrf/i,
  /^__RequestVerificationToken/i,
  /^anti-?forgery/i,
]);

export const NOISE_COOKIE_PATTERNS = Object.freeze([
  /^_ga(_.*)?$/i,
  /^_gid$/i,
  /^_gat/i,
  /^_fbp$/i,
  /^_fbc$/i,
  /^_gcl_/i,
  /^__utm[a-z]$/i,
  /^ajs_anonymous_id$/i,
  /^OptanonConsent$/i,
  /^OptanonAlertBoxClosed$/i,
  /^CookieConsent$/i,
  /^euconsent/i,
  /^_hjSession/i,
  /^intercom-/i,
  /^mp_.*_mixpanel$/i,
  /^(lang|locale|theme|color_scheme|tz|timezone|currency|cookie_banner)$/i,
]);

export const ANTIBOT_COOKIE_PATTERNS = Object.freeze([
  /^__cf_bm$/i,
  /^cf_clearance$/i,
  /^__cfduid$/i,
  /^_abck$/i,
  /^bm_sz$/i,
  /^ak_bmsc$/i,
  /^datadome$/i,
  /^px\d*$/i,
  /^_px[0-9a-z_]*$/i,
]);

export const AUTH_STORAGE_KEY_PATTERNS = Object.freeze([
  { pattern: /^oidc\.user:/i, label: 'OIDC client token state', mechanism: 'OAuth / OIDC storage', rotationRisk: true },
  { pattern: /^msal\./i, label: 'Microsoft MSAL token cache', mechanism: 'MSAL OAuth cache', rotationRisk: true },
  { pattern: /^firebase:authUser:/i, label: 'Firebase Auth session entry', mechanism: 'Firebase Auth storage', rotationRisk: true },
  { pattern: /^CognitoIdentityServiceProvider\./i, label: 'AWS Cognito token cache', mechanism: 'AWS Cognito storage', rotationRisk: true },
  { pattern: /^sb-[a-z0-9-]+-auth-token$/i, label: 'Supabase auth storage', mechanism: 'Supabase token storage', rotationRisk: true },
  { pattern: /^@@auth0spajs@@/i, label: 'Auth0 SPA token cache', mechanism: 'Auth0 SPA storage', rotationRisk: true },
  { pattern: /(access[-_.]?token|refresh[-_.]?token|id[-_.]?token|auth[-_.]?token|bearer|jwt|session[-_.]?(id|token|state|key)|csrf[-_.]?token|xsrf)/i, label: 'Potential authentication token', mechanism: 'Browser storage token', rotationRisk: false },
  { pattern: /^(token|auth|sid|sso|logged_?in_?user|user_?session)$/i, label: 'Potential application session/token key', mechanism: 'Browser storage token', rotationRisk: false },
]);

export const AUTH_ENDPOINT_PATTERNS = Object.freeze([
  { pattern: /\/(login|signin|sign-in|log-in)\b/i, kind: 'login' },
  { pattern: /\/(logout|signout|sign-out|log-out)\b/i, kind: 'logout' },
  { pattern: /\/(oauth|oauth2|oidc|authorize|callback)\b/i, kind: 'oauth' },
  { pattern: /\/(refresh|token\/refresh|refresh-token|silent-refresh|reauth)\b/i, kind: 'refresh' },
  { pattern: /\/(token|auth|session|me|whoami|profile|user\/current|account)\b/i, kind: 'auth_api' },
  { pattern: /\/(sso|saml|acs|webauthn|mfa|2fa|otp|challenge)\b/i, kind: 'federated_or_mfa' },
]);

export const AUTH_INDEXEDDB_NAME_PATTERNS = Object.freeze([
  /firebaseLocalStorageDb/i,
  /auth/i,
  /oidc/i,
  /msal/i,
  /amplify/i,
  /supabase/i,
  /okta/i,
  /session/i,
]);

export const CRYPTO_DEFAULTS = Object.freeze({
  PBKDF2_ITERATIONS: 310000,
  PBKDF2_HASH: 'SHA-256',
  SALT_BYTES: 16,
  IV_BYTES: 12,
  KEY_LENGTH: 256,
  AUTO_LOCK_MINUTES: 30,
});

