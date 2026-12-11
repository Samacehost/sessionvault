/**
 * Shared UI Utilities for Popup and Dashboard
 * Strict HTML escaping, Chrome RPC transport, theme persistence, and crisp formatting.
 */

import { PROFILE_STATUS_LABELS } from './constants.js';

const THEME_STORAGE_KEY = 'sv_ui_theme';

/**
 * Send typed RPC request to the SessionVault background service worker.
 *
 * @param {string} action
 * @param {object} [payload]
 * @returns {Promise<any>}
 */
export async function rpc(action, payload = {}) {
  const response = await chrome.runtime.sendMessage({ action, payload });
  if (!response) {
    throw new Error('No response from SessionVault service worker.');
  }
  if (!response.ok) {
    throw new Error(response.error || 'Operation failed.');
  }
  return response.data;
}

/**
 * Strictly escape untrusted text (page titles, domains, cookie names, storage keys)
 * before HTML interpolation.
 *
 * @param {unknown} value
 * @returns {string}
 */
export function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/**
 * Format timestamp nicely for tabular enterprise UI.
 *
 * @param {number|null|undefined} ts
 * @returns {string}
 */
export function formatDateTime(ts) {
  if (!ts || !Number.isFinite(ts)) return '—';
  const d = new Date(ts);
  return d.toLocaleString(undefined, {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

/**
 * Format countdown or expired indicator cleanly.
 *
 * @param {number|null|undefined} expiresAt
 * @param {string} [fallbackLabel]
 * @returns {{ text: string, expired: boolean }}
 */
export function formatExpiryStatus(expiresAt, fallbackLabel = 'Session-scoped') {
  if (!expiresAt || !Number.isFinite(expiresAt)) {
    return { text: fallbackLabel, expired: false };
  }
  const now = Date.now();
  if (expiresAt <= now) {
    return { text: `Expired (${formatDateTime(expiresAt)})`, expired: true };
  }
  const diffMin = Math.round((expiresAt - now) / 60_000);
  if (diffMin < 60) return { text: `Expires in ${diffMin}m`, expired: false };
  const diffHrs = Math.round(diffMin / 60);
  if (diffHrs < 48) return { text: `Expires in ${diffHrs}h`, expired: false };
  const diffDays = Math.round(diffHrs / 24);
  return { text: `Expires in ${diffDays}d`, expired: false };
}

/**
 * Map 7-state profile lifecycle status to badge label & semantic tone.
 *
 * @param {string} status
 * @returns {{ label: string, tone: string }}
 */
export function getLifecycleBadge(status) {
  const label = PROFILE_STATUS_LABELS[status] || 'Unknown';
  switch (status) {
    case 'restoration_verified':
      return { label, tone: 'success' };
    case 'preservation_supported':
    case 'detected':
      return { label, tone: 'accent' };
    case 'restoration_attempted':
      return { label, tone: 'warning' };
    case 'session_expired_or_revoked':
    case 'preservation_unsupported':
      return { label, tone: 'danger' };
    default:
      return { label, tone: 'neutral' };
  }
}

/**
 * Map restoration verification result to badge tone.
 *
 * @param {string} result
 * @returns {string}
 */
export function getResultTone(result) {
  switch (result) {
    case 'successfully_restored':
      return 'success';
    case 'partially_restored':
    case 'requires_user_intervention':
      return 'warning';
    case 'session_expired':
    case 'session_revoked':
    case 'restoration_unsupported':
      return 'danger';
    default:
      return 'neutral';
  }
}

/**
 * Load & apply light/dark UI theme cleanly using chrome.storage.local.
 */
export async function initTheme() {
  let theme = 'dark';
  try {
    const res = await chrome.storage.local.get(THEME_STORAGE_KEY);
    if (res?.[THEME_STORAGE_KEY] === 'light' || res?.[THEME_STORAGE_KEY] === 'dark') {
      theme = res[THEME_STORAGE_KEY];
    }
  } catch {
    // default dark
  }
  document.documentElement.setAttribute('data-theme', theme);
  return theme;
}

export async function toggleTheme() {
  const current = document.documentElement.getAttribute('data-theme') || 'dark';
  const next = current === 'dark' ? 'light' : 'dark';
  document.documentElement.setAttribute('data-theme', next);
  try {
    await chrome.storage.local.set({ [THEME_STORAGE_KEY]: next });
  } catch {
    // ignore
  }
  return next;
}

/**
 * Build a crisp neutral fallback monogram when tab favicon is absent or non-HTTP.
 *
 * @param {string} domain
 * @returns {string}
 */
export function getDomainInitial(domain) {
  const clean = (domain || '?').replace(/^www\./, '');
  return clean.charAt(0).toUpperCase() || '?';
}

/**
 * Trigger a browser JSON file download without sending it to a remote service.
 *
 * @param {string} filename
 * @param {unknown} data
 * @param {boolean} [compact=false] When true, writes single-line JSON matching cookies.txt format
 */
export function downloadJsonFile(filename, data, compact = false) {
  const serialized = compact ? JSON.stringify(data) : JSON.stringify(data, null, 2);
  const mimeType = /\.(txt|text)$/i.test(filename) ? 'text/plain;charset=utf-8' : 'application/json';
  const blob = new Blob([serialized], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
