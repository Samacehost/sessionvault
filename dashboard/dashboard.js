/**
 * SessionVault Enterprise Dashboard Controller (Direct Unencrypted Local Access Mode)
 * Profile inspection, raw cookie JSON view/copy/export/import, live open-tab scanning,
 * multi-snapshot management, compatibility tracking, and MV3 permissions.
 */

import {
  hasOriginPermission,
  requestOriginPermission,
} from '../background/permission-manager.js';
import { isInspectableUrl, normalizeOrigin } from '../shared/origin-utils.js';
import {
  downloadJsonFile,
  escapeHtml,
  formatDateTime,
  formatExpiryStatus,
  getDomainInitial,
  getLifecycleBadge,
  getResultTone,
  initTheme,
  rpc,
  toggleTheme,
} from '../shared/ui-helpers.js';

const el = (id) => document.getElementById(id);

let activeView = 'overview';
let selectedOrigin = null;
let dashboardData = null;
let openTabs = [];
let auditLogs = [];
let modalHandler = null;
let cookieInventoryRows = [];
let cookieInventoryRowsById = new Map();
const revealedCookieValues = new Set();

document.addEventListener('DOMContentLoaded', async () => {
  await initTheme();
  bindStaticEvents();
  await loadModeratorConnectionSettings();
  await refreshDashboard();
});

function bindStaticEvents() {
  el('btn-dash-theme').addEventListener('click', () => toggleTheme());

  document.querySelectorAll('.nav-item').forEach((btn) => {
    btn.addEventListener('click', () => {
      switchView(btn.dataset.view);
    });
  });

  el('search-profiles').addEventListener('input', renderProfilesTable);
  el('filter-status').addEventListener('change', renderProfilesTable);
  el('search-cookies').addEventListener('input', renderCookieInventory);
  el('filter-cookies').addEventListener('change', renderCookieInventory);
  el('btn-cookie-scan').addEventListener('click', () => handleDiscoverAllActiveSessions({ sendMetadata: true }));
  el('btn-save-moderator-config').addEventListener('click', saveModeratorConnectionSettings);
  el('btn-refresh-cookies').addEventListener('click', refreshDashboard);
  el('btn-refresh-tabs').addEventListener('click', refreshOpenTabs);
  el('btn-scan-open-tabs').addEventListener('click', handleDiscoverAllActiveSessions);
  el('btn-discover-all').addEventListener('click', handleDiscoverAllActiveSessions);
  el('btn-save-all-discovered').addEventListener('click', handleSaveAllDiscoveredModal);

  // Live auto-refresh open browser tabs when Dashboard receives focus or tabs change
  let tabSyncTimer = null;
  const scheduleTabRefresh = () => {
    clearTimeout(tabSyncTimer);
    tabSyncTimer = setTimeout(() => {
      refreshOpenTabs().catch(() => {});
    }, 300);
  };
  window.addEventListener('focus', scheduleTabRefresh);
  document.addEventListener('visibilitychange', () => {
    if (!document.hidden) scheduleTabRefresh();
  });
  if (chrome.tabs?.onCreated) {
    chrome.tabs.onCreated.addListener(scheduleTabRefresh);
    chrome.tabs.onUpdated.addListener(scheduleTabRefresh);
    chrome.tabs.onRemoved.addListener(scheduleTabRefresh);
  }

  el('btn-open-inspect-modal').addEventListener('click', openInspectWebsiteModal);
  el('btn-quick-capture-open').addEventListener('click', openQuickCaptureModal);

  // Direct Cookie JSON Exports & Imports
  el('btn-export-cookies-all').addEventListener('click', exportAllCookiesJson);
  el('btn-sessions-export-all-cookies').addEventListener('click', exportAllCookiesJson);
  el('btn-copy-cookies-all').addEventListener('click', copyAllCookiesJson);
  el('btn-export-backup').addEventListener('click', exportFullBackupJson);
  el('input-import-file').addEventListener('change', handleBackupFileSelected);

  el('btn-refresh-perms').addEventListener('click', refreshDashboard);
  el('btn-clear-audit').addEventListener('click', () => {
    openModal({
      title: 'Clear Local Activity Log',
      description: 'Remove all recorded inspection and restoration events from IndexedDB?',
      confirmLabel: 'Clear Activity Log',
      danger: true,
      onConfirm: async () => {
        await rpc('APP_CLEAR_AUDIT_LOGS');
        await refreshAuditLogs();
        showBanner('Local activity log cleared.', 'neutral');
      },
    });
  });

  el('modal-cancel').addEventListener('click', closeModal);
  el('modal-confirm').addEventListener('click', async () => {
    if (!modalHandler) {
      closeModal();
      return;
    }
    const btn = el('modal-confirm');
    btn.disabled = true;
    try {
      await modalHandler();
      closeModal();
    } catch (err) {
      showBanner(err.message, 'danger');
    } finally {
      btn.disabled = false;
    }
  });

  document.addEventListener('click', handleDelegatedClick);
}

async function handleDelegatedClick(event) {
  const target = event.target.closest('[data-action]');
  if (!target) return;

  const action = target.dataset.action;
  const origin = target.dataset.origin || '';
  const tabId = target.dataset.tabId ? Number(target.dataset.tabId) : undefined;
  const sessionId = target.dataset.sessionId || '';

  try {
    if (action === 'toggle-cookie-value') {
      const cookieId = target.dataset.cookieId;
      const cookie = cookieInventoryRowsById.get(cookieId);
      if (!cookie) return;
      const valueEl = target.closest('tr')?.querySelector('.cookie-value-text');
      if (!valueEl) return;
      if (revealedCookieValues.has(cookieId)) {
        revealedCookieValues.delete(cookieId);
        valueEl.textContent = maskCookieValue(cookie.value);
        valueEl.classList.add('cookie-value-hidden');
        target.textContent = 'Show';
        target.setAttribute('aria-label', `Show value for ${cookie.name}`);
      } else {
        revealedCookieValues.add(cookieId);
        valueEl.textContent = cookie.value || '(empty)';
        valueEl.classList.remove('cookie-value-hidden');
        target.textContent = 'Hide';
        target.setAttribute('aria-label', `Hide value for ${cookie.name}`);
      }
      return;
    }

    if (action === 'select-profile') {
      selectedOrigin = origin;
      renderProfilesTable();
      await renderSelectedProfileDetail();
      return;
    }

    if (action === 'inspect-origin') {
      if (!(await hasOriginPermission(origin))) {
        const perm = await requestOriginPermission(origin);
        if (!perm.granted) {
          showBanner(`Host permission denied for ${origin}.`, 'warning');
          return;
        }
      }
      const res = await rpc('APP_INSPECT_ORIGIN', { origin, tabId });
      selectedOrigin = origin;
      showBanner(
        res.architectureChanged
          ? `Refreshed ${origin}. Auth architecture drift: ${res.driftNotes.join('; ')}`
          : `Inspected ${origin} (${res.profile.confidence} confidence).`,
        res.architectureChanged ? 'warning' : 'success'
      );
      await refreshDashboard();
      return;
    }

    if (action === 'capture-origin') {
      openModal({
        title: 'Save Current Session',
        description: `Capture active cookies (in standard Chrome cookie JSON format) and identified auth storage keys for ${origin}.`,
        fieldsHtml: `
          <label class="field">
            <span>Snapshot Label</span>
            <input id="modal-capture-label" type="text" maxlength="64" placeholder="e.g. Primary workspace" />
          </label>
        `,
        confirmLabel: 'Save Session',
        onConfirm: async () => {
          if (!(await hasOriginPermission(origin))) {
            const perm = await requestOriginPermission(origin);
            if (!perm.granted) throw new Error('Host permission denied.');
          }
          const label = document.getElementById('modal-capture-label')?.value?.trim() || '';
          const res = await rpc('APP_CAPTURE_SESSION', { origin, tabId, label, userApproved: true });
          selectedOrigin = origin;
          showBanner(`Saved session snapshot (${res.session.cookieCount} cookies, ${res.session.storageKeyCount} storage keys).`, 'success');
          await refreshDashboard();
        },
      });
      return;
    }

    if (action === 'view-cookies-json') {
      const cookies = await rpc('APP_EXPORT_COOKIES', { sessionId });
      const compactJson = JSON.stringify(cookies);
      const prettyJson = JSON.stringify(cookies, null, 2);
      openModal({
        title: `Cookies (.txt) (${cookies.length} entries) — ${origin}`,
        description: 'Direct unencrypted Chrome cookie array formatted identically to cookies.txt for import into cookie extensions.',
        wide: true,
        fieldsHtml: `
          <div class="button-row">
            <button type="button" id="btn-modal-copy-compact" class="btn btn-secondary btn-sm">Copy Single-Line (cookies.txt format)</button>
            <button type="button" id="btn-modal-download-json" class="btn btn-primary btn-sm">Download cookies.txt</button>
          </div>
          <pre class="json-viewer">${escapeHtml(prettyJson)}</pre>
        `,
        confirmLabel: 'Copy Pretty Format',
        onConfirm: async () => {
          await navigator.clipboard.writeText(prettyJson);
          showBanner(`Copied ${cookies.length} cookie(s) to clipboard.`, 'success');
        },
      });

      document.getElementById('btn-modal-copy-compact')?.addEventListener('click', async () => {
        await navigator.clipboard.writeText(compactJson);
        showBanner(`Copied ${cookies.length} cookie(s) in single-line cookies.txt format.`, 'success');
      });
      document.getElementById('btn-modal-download-json')?.addEventListener('click', () => {
        const host = origin ? new URL(origin).hostname : 'site';
        downloadJsonFile(`${host}-cookies.txt`, cookies, true);
        showBanner(`Downloaded ${host}-cookies.txt (${cookies.length} cookie(s)).`, 'success');
      });
      return;
    }

    if (action === 'export-session-cookies') {
      const cookies = await rpc('APP_EXPORT_COOKIES', { sessionId });
      const host = origin ? new URL(origin).hostname : 'site';
      downloadJsonFile(`${host}-cookies.txt`, cookies, true);
      showBanner(`Exported ${cookies.length} cookie(s) as ${host}-cookies.txt.`, 'success');
      return;
    }

    if (action === 'restore-session') {
      openModal({
        title: 'Restore Session & Verify Auth',
        description: `SessionVault will validate origin match (${origin}), restore compatible cookies & storage, reload the website, and check whether authentication succeeds.`,
        confirmLabel: 'Restore & Verify',
        onConfirm: async () => {
          if (!(await hasOriginPermission(origin))) {
            const perm = await requestOriginPermission(origin);
            if (!perm.granted) throw new Error('Host permission denied.');
          }
          const report = await rpc('APP_RESTORE_SESSION', {
            origin,
            sessionId: sessionId || undefined,
            tabId,
            userConfirmed: true,
          });
          showBanner(`${report.resultLabel}: ${report.summary}`, getResultTone(report.result));
          await refreshDashboard();
        },
      });
      return;
    }

    if (action === 'delete-session') {
      openModal({
        title: 'Delete Saved Session Snapshot',
        description: `Permanently delete this snapshot for ${origin}?`,
        confirmLabel: 'Delete Snapshot',
        danger: true,
        onConfirm: async () => {
          await rpc('APP_DELETE_SESSION', { sessionId });
          showBanner('Deleted session snapshot.', 'neutral');
          await refreshDashboard();
        },
      });
      return;
    }

    if (action === 'delete-profile') {
      openModal({
        title: 'Delete Website Profile',
        description: `Delete profile and ALL saved sessions for ${origin}?`,
        confirmLabel: 'Delete Everything',
        danger: true,
        onConfirm: async () => {
          await rpc('APP_DELETE_PROFILE', { origin });
          if (selectedOrigin === origin) selectedOrigin = null;
          showBanner(`Removed profile and saved sessions for ${origin}.`, 'neutral');
          await refreshDashboard();
        },
      });
      return;
    }

    if (action === 'toggle-autocapture') {
      const next = target.dataset.next === 'true';
      openModal({
        title: next ? 'Approve Automatic Session Updates' : 'Disable Automatic Updates',
        description: next
          ? `Allow SessionVault to automatically re-capture updated auth cookies specifically for ${origin}?`
          : `Stop automatic cookie-mutation re-captures for ${origin}?`,
        confirmLabel: next ? 'Approve for This Site' : 'Disable',
        onConfirm: async () => {
          await rpc('APP_SET_AUTO_CAPTURE', { origin, approved: next });
          showBanner(`Auto-capture ${next ? 'approved' : 'disabled'} for ${origin}.`, 'success');
          await refreshDashboard();
        },
      });
      return;
    }

    if (action === 'revoke-permission') {
      const pattern = target.dataset.pattern;
      openModal({
        title: 'Revoke Optional Host Permission',
        description: `Revoke Chrome host permission (${pattern})? Inspection and restoration on this site will pause until granted again.`,
        confirmLabel: 'Revoke Access',
        danger: true,
        onConfirm: async () => {
          await rpc('APP_REVOKE_PERMISSION', { pattern });
          showBanner(`Revoked permission ${pattern}.`, 'neutral');
          await refreshDashboard();
        },
      });
    }
  } catch (err) {
    showBanner(err.message, 'danger');
  }
}

async function refreshDashboard() {
  dashboardData = await rpc('APP_GET_DASHBOARD_SUMMARY');
  openTabs = await rpc('APP_GET_OPEN_TABS');
  auditLogs = await rpc('APP_GET_AUDIT_LOGS', { limit: 80 });
  revealedCookieValues.clear();

  renderOverviewKpis();
  renderProfilesTable();
  renderOpenTabs();
  renderAllSessionsView();
  renderCookieInventory();
  renderCompatibilityView();
  renderSecurityView();
  await renderSelectedProfileDetail();
}

async function refreshOpenTabs() {
  openTabs = await rpc('APP_GET_OPEN_TABS');
  renderOpenTabs();
}

async function refreshAuditLogs() {
  auditLogs = await rpc('APP_GET_AUDIT_LOGS', { limit: 80 });
  renderSecurityView();
}

function switchView(view) {
  activeView = view;
  document.querySelectorAll('.nav-item').forEach((n) => n.classList.toggle('active', n.dataset.view === view));
  document.querySelectorAll('.view-section').forEach((s) => s.classList.toggle('hidden', s.id !== `view-${view}`));
  const viewHeadings = {
    overview: ['Authentication Profiles & Overview', 'Local detection, unencrypted Chrome cookie JSON export, and verified session restoration.'],
    sessions: ['Saved Sessions', 'Review and manage locally stored session snapshots.'],
    cookies: ['Cookie Inventory', 'Structured cookie records from saved snapshots, with sensitive values masked by default.'],
    compatibility: ['Compatibility Matrix', 'Deterministic behavior tracking and server policy observations.'],
    security: ['Export, Permissions & Activity', 'Manage local exports, host permissions, and the activity log.'],
  };
  const heading = viewHeadings[view];
  if (heading) {
    el('page-title').textContent = heading[0];
    el('page-subtitle').textContent = heading[1];
  }
}

function renderOverviewKpis() {
  const m = dashboardData.metrics || {};
  el('kpi-sites').textContent = String(m.totalSavedWebsites || 0);
  el('kpi-active').textContent = String(m.activeSavedProfiles || 0);
  el('kpi-expired').textContent = String(m.expiredSessions || 0);
  el('kpi-sync').textContent = formatDateTime(m.lastActivityAt);
}

function renderProfilesTable() {
  const wrap = el('profiles-list-wrap');
  const query = (el('search-profiles').value || '').trim().toLowerCase();
  const statusFilter = el('filter-status').value;

  const filtered = (dashboardData.profiles || []).filter((p) => {
    if (statusFilter !== 'all' && p.lifecycleStatus !== statusFilter) return false;
    if (query) {
      const hay = `${p.domain} ${p.origin} ${p.authType || ''} ${(p.detectedMechanisms || []).join(' ')}`.toLowerCase();
      if (!hay.includes(query)) return false;
    }
    return true;
  });

  if (!selectedOrigin && filtered.length > 0) {
    selectedOrigin = filtered[0].origin;
  }

  if (filtered.length === 0) {
    wrap.innerHTML = '<div class="empty-state">No inspected websites match your filter yet. Inspect an open tab or click "Inspect Website".</div>';
    return;
  }

  const rows = filtered.map((p) => {
    const badge = getLifecycleBadge(p.lifecycleStatus);
    const isSelected = p.origin === selectedOrigin;
    const avatar = p.favIconUrl
      ? `<img src="${escapeHtml(p.favIconUrl)}" alt="" />`
      : escapeHtml(getDomainInitial(p.domain));
    const sourceBadge = p.discoverySource === 'closed_tab_cookies'
      ? '<span class="chip">Closed Tab</span>'
      : (p.discoverySource === 'open_tab' ? '<span class="chip">Open Tab</span>' : '');

    return `
      <tr class="${isSelected ? 'selected' : ''}" data-action="select-profile" data-origin="${escapeHtml(p.origin)}">
        <td>
          <div class="site-cell">
            <div class="avatar-sm">${avatar}</div>
            <div>
              <div class="fw-500">${escapeHtml(p.domain)} ${sourceBadge}</div>
              <div class="muted mono text-xs">${escapeHtml(p.origin)}</div>
            </div>
          </div>
        </td>
        <td>${escapeHtml(p.authType || 'Unclassified')}</td>
        <td><span class="pill pill-${badge.tone}">${escapeHtml(badge.label)}</span></td>
        <td class="mono">${p.sessionCount || 0}</td>
        <td class="muted">${escapeHtml(formatDateTime(p.lastCaptureAt || p.lastInspectedAt))}</td>
      </tr>
    `;
  }).join('');

  wrap.innerHTML = `
    <table class="data-table">
      <thead>
        <tr>
          <th>Website</th>
          <th>Auth Architecture</th>
          <th>State</th>
          <th>Snapshots</th>
          <th>Last Activity</th>
        </tr>
      </thead>
      <tbody>${rows}</tbody>
    </table>
  `;
}

function renderOpenTabs() {
  const wrap = el('open-tabs-wrap');
  el('open-tabs-count').textContent = String((openTabs || []).length);
  if (!openTabs || openTabs.length === 0) {
    wrap.innerHTML = '<div class="empty-state">No open http/https tabs detected. Open a website tab in Chrome and it will appear here automatically.</div>';
    return;
  }

  wrap.innerHTML = openTabs.map((t) => `
    <div class="tab-tile">
      <div class="tab-tile-head">
        <div class="avatar-sm">${t.favIconUrl ? `<img src="${escapeHtml(t.favIconUrl)}" alt="" />` : escapeHtml(getDomainInitial(new URL(t.origin).hostname))}</div>
        <div class="flex-1-min0">
          <div class="tab-tile-title" title="${escapeHtml(t.title)}">${escapeHtml(t.title)}</div>
          <div class="tab-tile-origin mono muted">${escapeHtml(t.origin)}${t.incognito ? ' (Incognito)' : ''}</div>
        </div>
      </div>
      <div class="button-row">
        <button class="btn btn-subtle btn-sm" data-action="inspect-origin" data-origin="${escapeHtml(t.origin)}" data-tab-id="${t.tabId}">
          ${t.permitted ? 'Inspect' : 'Allow & Inspect'}
        </button>
        <button class="btn btn-secondary btn-sm" data-action="capture-origin" data-origin="${escapeHtml(t.origin)}" data-tab-id="${t.tabId}">
          Save Session
        </button>
      </div>
    </div>
  `).join('');
}

async function handleDiscoverAllActiveSessions({ sendMetadata = false } = {}) {
  const headerBtn = el('btn-discover-all');
  const cardBtn = el('btn-scan-open-tabs');
  const inventoryBtn = el('btn-cookie-scan');
  const activeButtons = sendMetadata ? [inventoryBtn] : [headerBtn, cardBtn];
  activeButtons.forEach((btn) => {
    btn.disabled = true;
    btn.textContent = sendMetadata ? 'Scanning & Sending...' : 'Scanning...';
  });

  try {
    if (sendMetadata) {
      const settings = await chrome.storage.local.get(['moderator_api_url', 'moderator_api_token']);
      if (!settings.moderator_api_url || !settings.moderator_api_token) {
        throw new Error('Configure the Moderator API URL and token in Dashboard > Export, Permissions & Activity first.');
      }
    }

    const res = await rpc('APP_DISCOVER_ACTIVE_SESSIONS');
    if (res.profiles?.length > 0 && !selectedOrigin) {
      selectedOrigin = res.profiles[0].origin;
    }
    if (sendMetadata) {
      const result = await rpc('APP_SYNC_COOKIE_METADATA', {
        scanId: crypto.randomUUID(),
        records: res.cookieMetadata || [],
      });
      showBanner(
        `Scan sent ${result.recordCount} cookie metadata record(s) for ${result.siteCount} site(s) to the Moderator Dashboard. Cookie values were not sent.`,
        'success'
      );
    } else {
      showBanner(
        res.totalDiscovered > 0
          ? `Discovered ${res.totalDiscovered} active session(s): ${res.openCount} open tab(s) and ${res.closedCount} closed-tab cookie session(s). No data was sent to the hosted dashboard.`
          : 'Discovered 0 active sessions across open and closed tabs. No data was sent to the hosted dashboard.',
        res.totalDiscovered > 0 ? 'success' : 'warning'
      );
    }
    await refreshDashboard();
  } catch (err) {
    showBanner(err.message, 'danger');
  } finally {
    activeButtons.forEach((btn) => {
      btn.disabled = false;
      btn.textContent = btn === inventoryBtn ? 'Scan & Send Metadata' : (
        btn === headerBtn ? 'Scan Open & Closed Sessions' : 'Scan Open & Closed'
      );
    });
  }
}

async function loadModeratorConnectionSettings() {
  const settings = await chrome.storage.local.get([
    'moderator_api_url',
    'moderator_api_token',
    'moderator_device_label',
  ]);
  el('moderator-server-url').value = settings.moderator_api_url || '';
  el('moderator-api-token').value = settings.moderator_api_token || '';
  el('moderator-device-label').value = settings.moderator_device_label || '';
  el('moderator-config-status').textContent = settings.moderator_api_token
    ? 'Connection configured'
    : 'Not configured';
  if (settings.moderator_api_token) {
    try {
      await rpc('APP_REGISTER_EXTENSION_DEVICE');
      const currentSettings = await chrome.storage.local.get('moderator_api_url');
      el('moderator-server-url').value = currentSettings.moderator_api_url || '';
      el('moderator-config-status').textContent = 'Connected · device checked in';
    } catch (err) {
      el('moderator-config-status').textContent = `Connection failed: ${err.message}`;
    }
  }
}

async function saveModeratorConnectionSettings() {
  try {
    const rawUrl = el('moderator-server-url').value.trim().replace(/\/+$/, '');
    const token = el('moderator-api-token').value.trim();
    const deviceLabel = el('moderator-device-label').value.trim().slice(0, 80) || 'SessionVault device';
    if (token.length < 32) {
      throw new Error('The metadata API token must contain at least 32 characters.');
    }

    let apiUrl = rawUrl;
    if (apiUrl) {
      const url = new URL(apiUrl);
      const isLocal = ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname);
      if ((url.protocol !== 'https:' && !(url.protocol === 'http:' && isLocal)) ||
          url.username || url.password || url.search || url.hash) {
        throw new Error('Use an HTTPS site URL. HTTP is allowed only for localhost development.');
      }
    } else {
      apiUrl = await rpc('APP_DETECT_MODERATOR_API');
    }

    await chrome.storage.local.set({
      moderator_api_url: apiUrl,
      moderator_api_token: token,
      moderator_device_label: deviceLabel,
    });
    await rpc('APP_REGISTER_EXTENSION_DEVICE');
    el('moderator-server-url').value = apiUrl;
    el('moderator-config-status').textContent = 'Connected · device checked in';
    showBanner('Moderator connection saved and this extension installation checked in. Cookie data was not sent.', 'success');
  } catch (err) {
    showBanner(err.message, 'danger');
  }
}

async function handleSaveAllDiscoveredModal() {
  const profiles = dashboardData?.profiles || [];
  if (profiles.length === 0) {
    showBanner('Click "Scan Open & Closed Sessions" first to discover active sites.', 'warning');
    return;
  }

  openModal({
    title: `Save Active Sessions (${profiles.length} website(s))`,
    description: `Capture and store cookies (and storage where open) for all ${profiles.length} discovered active website(s) across open and closed tabs so you can export them as .txt.`,
    fieldsHtml: `
      <label class="field">
        <span>Batch Label</span>
        <input id="modal-batch-label" type="text" maxlength="64" value="Active browser scan" />
      </label>
    `,
    confirmLabel: `Save ${profiles.length} Session(s)`,
    onConfirm: async () => {
      const label = document.getElementById('modal-batch-label')?.value?.trim() || 'Active scan capture';
      const tabByOrigin = new Map((openTabs || []).map((t) => [t.origin, t.tabId]));
      const targets = profiles.map((p) => ({
        origin: p.origin,
        tabId: tabByOrigin.get(p.origin) || undefined,
      }));
      const res = await rpc('APP_CAPTURE_BATCH', {
        targets,
        label,
        userApproved: true,
      });
      showBanner(
        `Saved ${res.savedCount} session(s) (${res.totalCookies} total cookies)${res.skippedCount ? `; ${res.skippedCount} skipped` : ''}.`,
        res.savedCount > 0 ? 'success' : 'warning'
      );
      await refreshDashboard();
    },
  });
}

async function renderSelectedProfileDetail() {
  const emptyEl = el('profile-detail-empty');
  const bodyEl = el('profile-detail-body');

  if (!selectedOrigin) {
    emptyEl.classList.remove('hidden');
    bodyEl.classList.add('hidden');
    return;
  }

  const detail = await rpc('APP_GET_PROFILE_DETAIL', { origin: selectedOrigin });
  const p = detail?.profile;
  if (!p) {
    emptyEl.classList.remove('hidden');
    bodyEl.classList.add('hidden');
    return;
  }

  emptyEl.classList.add('hidden');
  bodyEl.classList.remove('hidden');

  const sessions = detail.sessions || [];
  const caps = p.preservationCapabilities || {};
  const badge = getLifecycleBadge(p.lifecycleStatus);

  const cookieRows = (p.cookieSummary || []).map((c) => `
    <tr>
      <td class="mono">${escapeHtml(c.name)}</td>
      <td>${escapeHtml(c.category)}</td>
      <td class="mono">${c.metadata.httpOnly ? 'H ' : ''}${c.metadata.secure ? 'S ' : ''}${escapeHtml(c.metadata.sameSite || '')}${c.metadata.hostOnly ? ' Host' : ''}</td>
      <td>${c.metadata.sessionBased ? 'Session' : escapeHtml(formatExpiryStatus(c.metadata.expirationDate * 1000).text)}</td>
      <td><span class="pill ${c.restorationCompatibility?.supported ? 'pill-success' : 'pill-danger'}">${c.restorationCompatibility?.supported ? 'Supported' : 'Restricted'}</span></td>
    </tr>
  `).join('');

  const lsKeys = p.storageSummary?.localStorageAuthKeys || [];
  const ssKeys = p.storageSummary?.sessionStorageAuthKeys || [];
  const idbStores = p.storageSummary?.indexedDbAuthStores || [];

  const snapshotsHtml = sessions.length
    ? sessions.map((s) => {
        const exp = formatExpiryStatus(s.expiresAt, s.expirationLabel);
        return `
          <li>
            <div class="row-between-wrap">
              <div>
                <div class="fw-500">${escapeHtml(s.label)}</div>
                <div class="muted mono text-xs">Captured ${escapeHtml(formatDateTime(s.capturedAt))} · ${s.cookieCount} cookies (${s.httpOnlyCount} HttpOnly), ${s.storageKeyCount} storage · <span class="${exp.expired ? 'text-danger' : ''}">${escapeHtml(exp.text)}</span></div>
              </div>
              <div class="button-row">
                <button class="btn btn-subtle btn-sm" data-action="view-cookies-json" data-origin="${escapeHtml(p.origin)}" data-session-id="${escapeHtml(s.id)}">Cookies JSON</button>
                <button class="btn btn-secondary btn-sm" data-action="export-session-cookies" data-origin="${escapeHtml(p.origin)}" data-session-id="${escapeHtml(s.id)}">Export</button>
                <button class="btn btn-primary btn-sm" data-action="restore-session" data-origin="${escapeHtml(p.origin)}" data-session-id="${escapeHtml(s.id)}">Restore</button>
                <button class="btn btn-danger btn-sm" data-action="delete-session" data-origin="${escapeHtml(p.origin)}" data-session-id="${escapeHtml(s.id)}">Delete</button>
              </div>
            </div>
          </li>
        `;
      }).join('')
    : '<li>No saved sessions yet. Click "Save Current Session" after signing in.</li>';

  bodyEl.innerHTML = `
    <div class="site-cell row-between-start">
      <div class="site-cell">
        <div class="avatar-sm">${p.favIconUrl ? `<img src="${escapeHtml(p.favIconUrl)}" alt="" />` : escapeHtml(getDomainInitial(p.domain))}</div>
        <div>
          <h2 class="text-15">${escapeHtml(p.domain)}</h2>
          <div class="muted mono text-11">${escapeHtml(p.origin)}</div>
        </div>
      </div>
      <span class="pill pill-${badge.tone}">${escapeHtml(badge.label)}</span>
    </div>

    <div class="button-row mt-12">
      <button class="btn btn-secondary btn-sm" data-action="inspect-origin" data-origin="${escapeHtml(p.origin)}">Refresh Profile</button>
      <button class="btn btn-primary btn-sm" data-action="capture-origin" data-origin="${escapeHtml(p.origin)}">Save Current Session</button>
      <button class="btn btn-subtle btn-sm" data-action="toggle-autocapture" data-origin="${escapeHtml(p.origin)}" data-next="${!p.autoCaptureApproved}">
        ${p.autoCaptureApproved ? 'Auto-Capture: Approved' : 'Auto-Capture: Off'}
      </button>
      <button class="btn btn-danger btn-sm" data-action="delete-profile" data-origin="${escapeHtml(p.origin)}">Delete Profile</button>
    </div>

    <div class="detail-section">
      <h3>Profile Overview</h3>
      <div class="kv-pair-grid">
        <div class="kv-box"><span class="kv-k">Auth Type</span><span class="kv-v">${escapeHtml(p.authType || '—')}</span></div>
        <div class="kv-box"><span class="kv-k">Overall Assessment</span><span class="kv-v">${escapeHtml(p.overallAssessment || 'Unknown')}</span></div>
        <div class="kv-box"><span class="kv-k">Detection Confidence</span><span class="kv-v">${escapeHtml(p.confidence || 'None')} (${p.confidenceScore || 0}%)</span></div>
        <div class="kv-box"><span class="kv-k">Last Capture</span><span class="kv-v">${escapeHtml(formatDateTime(p.lastCaptureAt))}</span></div>
        <div class="kv-box"><span class="kv-k">Last Restoration</span><span class="kv-v">${escapeHtml(p.lastRestorationResultLabel || 'Not attempted')}</span></div>
        <div class="kv-box"><span class="kv-k">Host Permission</span><span class="kv-v">${detail.permitted ? 'Granted' : 'Not granted'}</span></div>
      </div>
      ${p.lastRestorationSummary ? `<p class="muted text-115">Last verification note: ${escapeHtml(p.lastRestorationSummary)}</p>` : ''}
    </div>

    <div class="detail-section">
      <h3>Detected Mechanisms</h3>
      <div class="chips-row">
        ${(p.detectedMechanisms || []).length
          ? p.detectedMechanisms.map((m) => `<span class="chip">${escapeHtml(m)}</span>`).join('')
          : '<span class="muted">No specific auth mechanisms recorded.</span>'}
      </div>
    </div>

    <div class="detail-section">
      <h3>Preservation Capabilities</h3>
      <ul class="list-clean">
        <li><strong>Cookies:</strong> ${escapeHtml(caps.cookies?.label || 'Unknown')} — <span class="muted">${escapeHtml(caps.cookies?.note || '')}</span></li>
        <li><strong>LocalStorage:</strong> ${escapeHtml(caps.localStorage?.label || 'Unknown')} — <span class="muted">${escapeHtml(caps.localStorage?.note || '')}</span></li>
        <li><strong>SessionStorage:</strong> ${escapeHtml(caps.sessionStorage?.label || 'Unknown')} — <span class="muted">${escapeHtml(caps.sessionStorage?.note || '')}</span></li>
        <li><strong>IndexedDB:</strong> ${escapeHtml(caps.indexedDb?.label || 'Unknown')} — <span class="muted">${escapeHtml(caps.indexedDb?.note || '')}</span></li>
        <li><strong>CSRF Protection:</strong> ${escapeHtml(caps.csrf?.label || 'Unknown')} — <span class="muted">${escapeHtml(caps.csrf?.note || '')}</span></li>
        <li><strong>Server Session Validity:</strong> ${escapeHtml(caps.serverSessionValidity?.label || 'Cannot be guaranteed')} — <span class="muted">${escapeHtml(caps.serverSessionValidity?.note || '')}</span></li>
      </ul>
    </div>

    <div class="detail-section">
      <h3>Saved Sessions (${sessions.length})</h3>
      <ul class="list-clean">${snapshotsHtml}</ul>
    </div>

    <div class="detail-section">
      <h3>Cookie Metadata Analysis (${(p.cookieSummary || []).length})</h3>
      ${cookieRows
        ? `<div class="table-wrap"><table class="data-table"><thead><tr><th>Name</th><th>Category</th><th>Flags</th><th>Expiry</th><th>Restore</th></tr></thead><tbody>${cookieRows}</tbody></table></div>`
        : '<span class="muted">No cookies recorded for this origin.</span>'}
    </div>

    <div class="detail-section">
      <h3>Browser Storage &amp; IndexedDB</h3>
      <ul class="list-clean">
        ${lsKeys.map((e) => `<li><span class="mono">${escapeHtml(e.key)}</span> · LocalStorage · ${escapeHtml(e.mechanism)} (${escapeHtml(e.confidence)})</li>`).join('')}
        ${ssKeys.map((e) => `<li><span class="mono">${escapeHtml(e.key)}</span> · SessionStorage · ${escapeHtml(e.mechanism)} (tab-scoped)</li>`).join('')}
        ${idbStores.map((d) => `<li><span class="mono">${escapeHtml(d.name)}</span> · IndexedDB (${escapeHtml((d.objectStores || []).join(', '))}) — <span class="muted">${escapeHtml(d.note)}</span></li>`).join('')}
        ${lsKeys.length === 0 && ssKeys.length === 0 && idbStores.length === 0 ? '<li>No auth-specific browser storage entries detected.</li>' : ''}
      </ul>
    </div>

    <div class="detail-section">
      <h3>Known Limitations &amp; MV3 Boundaries</h3>
      <ul class="list-clean">
        ${(p.knownLimitations || []).map((l) => `<li>${escapeHtml(l)}</li>`).join('')}
      </ul>
    </div>
  `;
}

function renderAllSessionsView() {
  const sessions = dashboardData.sessions || [];
  el('sessions-count-badge').textContent = `${sessions.length} snapshot${sessions.length === 1 ? '' : 's'}`;
  const wrap = el('all-sessions-wrap');
  if (sessions.length === 0) {
    wrap.innerHTML = '<div class="empty-state">No saved session snapshots yet.</div>';
    return;
  }

  const rows = sessions.map((s) => {
    const exp = formatExpiryStatus(s.expiresAt, s.expirationLabel);
    return `
      <tr>
        <td class="mono">${escapeHtml(s.origin)}</td>
        <td>${escapeHtml(s.label)}</td>
        <td class="mono">${s.cookieCount} (${s.httpOnlyCount} HttpOnly)</td>
        <td class="mono">${s.storageKeyCount}</td>
        <td class="${exp.expired ? 'text-danger' : ''}">${escapeHtml(exp.text)}</td>
        <td class="muted">${escapeHtml(formatDateTime(s.capturedAt))}</td>
        <td>
          <div class="button-row">
            <button class="btn btn-subtle btn-sm" data-action="view-cookies-json" data-origin="${escapeHtml(s.origin)}" data-session-id="${escapeHtml(s.id)}">View JSON</button>
            <button class="btn btn-secondary btn-sm" data-action="export-session-cookies" data-origin="${escapeHtml(s.origin)}" data-session-id="${escapeHtml(s.id)}">Export</button>
            <button class="btn btn-primary btn-sm" data-action="restore-session" data-origin="${escapeHtml(s.origin)}" data-session-id="${escapeHtml(s.id)}">Restore</button>
            <button class="btn btn-danger btn-sm" data-action="delete-session" data-origin="${escapeHtml(s.origin)}" data-session-id="${escapeHtml(s.id)}">Delete</button>
          </div>
        </td>
      </tr>
    `;
  }).join('');

  wrap.innerHTML = `
    <table class="data-table">
      <thead>
        <tr>
          <th>Origin</th>
          <th>Label</th>
          <th>Cookies</th>
          <th>Storage</th>
          <th>Expiration</th>
          <th>Captured</th>
          <th>Actions</th>
        </tr>
      </thead>
      <tbody>${rows}</tbody>
    </table>
  `;
}

function getCookieInventoryRows() {
  const sessions = dashboardData?.sessions || [];
  return sessions.flatMap((session) =>
    (session.cookies || []).map((cookie, index) => ({
      ...cookie,
      id: `${session.id}:${index}`,
      origin: session.origin || '',
      snapshotLabel: session.label || 'Saved snapshot',
      capturedAt: session.capturedAt,
    }))
  );
}

function maskCookieValue(value) {
  return value ? '••••••••' : '(empty)';
}

function renderCookieInventory() {
  const wrap = el('cookie-inventory-wrap');
  if (!wrap || !dashboardData) return;

  cookieInventoryRows = getCookieInventoryRows();
  cookieInventoryRowsById = new Map(cookieInventoryRows.map((cookie) => [cookie.id, cookie]));

  const uniqueOrigins = new Set(cookieInventoryRows.map((cookie) => cookie.origin).filter(Boolean));
  el('cookie-kpi-total').textContent = String(cookieInventoryRows.length);
  el('cookie-kpi-sites').textContent = String(uniqueOrigins.size);
  el('cookie-kpi-secure').textContent = String(cookieInventoryRows.filter((cookie) => cookie.secure).length);
  el('cookie-kpi-httponly').textContent = String(cookieInventoryRows.filter((cookie) => cookie.httpOnly).length);
  el('cookie-kpi-session').textContent = String(cookieInventoryRows.filter((cookie) => cookie.session).length);

  const query = (el('search-cookies').value || '').trim().toLowerCase();
  const filter = el('filter-cookies').value;
  const filtered = cookieInventoryRows.filter((cookie) => {
    const searchable = `${cookie.domain || ''} ${cookie.name || ''} ${cookie.path || ''} ${cookie.origin || ''}`.toLowerCase();
    if (query && !searchable.includes(query)) return false;
    const expired = !cookie.session && cookie.expirationDate > 0 && cookie.expirationDate * 1000 <= Date.now();
    if (filter === 'secure' && !cookie.secure) return false;
    if (filter === 'httponly' && !cookie.httpOnly) return false;
    if (filter === 'session' && !cookie.session) return false;
    if (filter === 'persistent' && cookie.session) return false;
    if (filter === 'expired' && !expired) return false;
    return true;
  });

  if (filtered.length === 0) {
    wrap.innerHTML = cookieInventoryRows.length
      ? '<div class="empty-state">No cookie records match the current search or filter.</div>'
      : '<div class="empty-state">No saved cookie records yet. Capture a session to populate the inventory.</div>';
    return;
  }

  const rows = filtered.map((cookie) => {
    const hidden = !revealedCookieValues.has(cookie.id);
    const isExpired = !cookie.session && cookie.expirationDate > 0 && cookie.expirationDate * 1000 <= Date.now();
    const expiration = cookie.session
      ? 'Session'
      : cookie.expirationDate
        ? formatDateTime(cookie.expirationDate * 1000)
        : 'Not set';
    const flags = [
      cookie.hostOnly ? '<span class="chip">Host only</span>' : '<span class="chip">Domain</span>',
      cookie.secure ? '<span class="pill pill-success">Secure</span>' : '<span class="pill pill-neutral">Not secure</span>',
      cookie.httpOnly ? '<span class="pill pill-accent">HttpOnly</span>' : '<span class="pill pill-neutral">Script-readable</span>',
    ].join(' ');

    return `
      <tr>
        <td class="mono">${escapeHtml(cookie.url || cookie.origin)}</td>
        <td class="mono">${escapeHtml(cookie.domain)}</td>
        <td class="mono">${escapeHtml(cookie.name)}</td>
        <td>
          <div class="cookie-value-cell">
            <span class="cookie-value-text mono ${hidden ? 'cookie-value-hidden' : ''}">${escapeHtml(hidden ? maskCookieValue(cookie.value) : (cookie.value || '(empty)'))}</span>
            <button class="btn btn-subtle btn-sm" data-action="toggle-cookie-value" data-cookie-id="${escapeHtml(cookie.id)}" aria-label="${hidden ? 'Show' : 'Hide'} value for ${escapeHtml(cookie.name)}">${hidden ? 'Show' : 'Hide'}</button>
          </div>
        </td>
        <td>${cookie.hostOnly ? 'Yes' : 'No'}</td>
        <td class="mono">${escapeHtml(cookie.path || '/')}</td>
        <td>${cookie.secure ? 'Yes' : 'No'}</td>
        <td>${cookie.httpOnly ? 'Yes' : 'No'}</td>
        <td>${escapeHtml(cookie.sameSite || 'unspecified')}</td>
        <td>${cookie.session ? 'Session' : 'Persistent'}</td>
        <td class="${isExpired ? 'text-danger' : ''}">${escapeHtml(isExpired ? `Expired · ${expiration}` : expiration)}</td>
        <td>
          <div class="cookie-source" title="${escapeHtml(cookie.snapshotLabel)}">
            <div>${escapeHtml(cookie.snapshotLabel)}</div>
            <div class="muted text-xs">${escapeHtml(cookie.domain || cookie.origin)} · ${escapeHtml(formatDateTime(cookie.capturedAt))}</div>
          </div>
        </td>
      </tr>
    `;
  }).join('');

  wrap.innerHTML = `
    <table class="data-table cookie-table">
      <thead>
        <tr>
          <th>URL</th>
          <th>Domain</th>
          <th>Name</th>
          <th>Value</th>
          <th>Host Only</th>
          <th>Path</th>
          <th>Secure</th>
          <th>HttpOnly</th>
          <th>SameSite</th>
          <th>Scope</th>
          <th>Expiration</th>
          <th>Snapshot</th>
        </tr>
      </thead>
      <tbody>${rows}</tbody>
    </table>
  `;
}

function renderCompatibilityView() {
  const profiles = dashboardData.profiles || [];
  const wrap = el('compatibility-wrap');
  if (profiles.length === 0) {
    wrap.innerHTML = '<div class="empty-state">Inspect websites to populate the compatibility matrix.</div>';
    return;
  }

  const rows = profiles.map((p) => `
    <tr>
      <td class="mono">${escapeHtml(p.domain)}</td>
      <td>${escapeHtml(p.overallAssessment)}</td>
      <td>${escapeHtml((p.supportedPreservationMethods || []).join(', ') || 'None')}</td>
      <td>${escapeHtml((p.unsupportedMechanisms || []).join(', ') || 'None observed')}</td>
      <td>${escapeHtml(p.lastRestorationResultLabel || 'Not tested')}</td>
      <td class="muted">${escapeHtml((p.knownLimitations || [])[0] || '—')}</td>
    </tr>
  `).join('');

  wrap.innerHTML = `
    <table class="data-table">
      <thead>
        <tr>
          <th>Domain</th>
          <th>Assessment</th>
          <th>Supported Preservation</th>
          <th>Unsupported / Caveats</th>
          <th>Last Restore Outcome</th>
          <th>Primary Limitation</th>
        </tr>
      </thead>
      <tbody>${rows}</tbody>
    </table>
  `;
}

function renderSecurityView() {
  const permsWrap = el('permissions-list-wrap');
  const perms = dashboardData.grantedOrigins || [];
  if (perms.length === 0) {
    permsWrap.innerHTML = '<div class="empty-state">No optional host permissions granted yet.</div>';
  } else {
    permsWrap.innerHTML = `
      <table class="data-table">
        <thead><tr><th>Origin Pattern</th><th>Action</th></tr></thead>
        <tbody>
          ${perms.map((pat) => `
            <tr>
              <td class="mono">${escapeHtml(pat)}</td>
              <td><button class="btn btn-danger btn-sm" data-action="revoke-permission" data-pattern="${escapeHtml(pat)}">Revoke</button></td>
            </tr>
          `).join('')}
        </tbody>
      </table>
    `;
  }

  const auditWrap = el('audit-log-wrap');
  if (!auditLogs || auditLogs.length === 0) {
    auditWrap.innerHTML = '<div class="empty-state">No activity log events recorded.</div>';
  } else {
    auditWrap.innerHTML = `
      <table class="data-table">
        <thead><tr><th>Time</th><th>Type</th><th>Origin</th><th>Event</th></tr></thead>
        <tbody>
          ${auditLogs.map((ev) => `
            <tr>
              <td class="muted mono">${escapeHtml(formatDateTime(ev.timestamp))}</td>
              <td class="mono">${escapeHtml(ev.type)}</td>
              <td class="mono">${escapeHtml(ev.origin || '—')}</td>
              <td>${escapeHtml(ev.summary)}</td>
            </tr>
          `).join('')}
        </tbody>
      </table>
    `;
  }
}

function openInspectWebsiteModal() {
  openModal({
    title: 'Inspect Website Origin',
    description: 'Enter an authorized http/https website URL. Chrome will prompt you for optional host permission before inspection.',
    fieldsHtml: `
      <label class="field">
        <span>Website URL or Origin</span>
        <input id="modal-inspect-url" type="url" placeholder="https://example.com" required />
      </label>
    `,
    confirmLabel: 'Grant Permission & Inspect',
    onConfirm: async () => {
      const rawUrl = document.getElementById('modal-inspect-url')?.value?.trim() || '';
      if (!isInspectableUrl(rawUrl)) {
        throw new Error('Enter a valid http:// or https:// website URL.');
      }
      const origin = normalizeOrigin(rawUrl);
      const perm = await requestOriginPermission(origin);
      if (!perm.granted) {
        throw new Error(`Permission denied for ${origin}.`);
      }
      await rpc('APP_INSPECT_ORIGIN', { origin });
      selectedOrigin = origin;
      switchView('overview');
      showBanner(`Inspected ${origin}.`, 'success');
      await refreshDashboard();
    },
  });
}

function openQuickCaptureModal() {
  if (!openTabs || openTabs.length === 0) {
    showBanner('No open http/https tabs available for quick capture.', 'warning');
    return;
  }

  const optionsHtml = openTabs.map((t) =>
    `<option value="${escapeHtml(t.origin)}" data-tab-id="${t.tabId}">${escapeHtml(t.title)} (${escapeHtml(t.origin)})</option>`
  ).join('');

  openModal({
    title: 'Quick Capture Active Tab Session',
    description: 'Select an open website tab to inspect and store its cookies JSON & supported auth storage.',
    fieldsHtml: `
      <label class="field">
        <span>Target Browser Tab</span>
        <select id="modal-qc-select">${optionsHtml}</select>
      </label>
      <label class="field">
        <span>Snapshot Label (Optional)</span>
        <input id="modal-qc-label" type="text" maxlength="64" placeholder="e.g. Main account" />
      </label>
    `,
    confirmLabel: 'Allow & Save Session',
    onConfirm: async () => {
      const sel = document.getElementById('modal-qc-select');
      const origin = sel.value;
      const tabId = Number(sel.selectedOptions[0]?.dataset?.tabId);
      const label = document.getElementById('modal-qc-label')?.value?.trim() || '';

      if (!(await hasOriginPermission(origin))) {
        const perm = await requestOriginPermission(origin);
        if (!perm.granted) throw new Error(`Permission denied for ${origin}.`);
      }
      const res = await rpc('APP_CAPTURE_SESSION', { origin, tabId, label, userApproved: true });
      selectedOrigin = origin;
      switchView('overview');
      showBanner(`Captured session for ${origin} (${res.session.cookieCount} cookies).`, 'success');
      await refreshDashboard();
    },
  });
}

async function exportAllCookiesJson() {
  try {
    const cookies = await rpc('APP_EXPORT_COOKIES', {});
    const stamp = new Date().toISOString().slice(0, 10);
    const filename = `sessionvault-cookies-${stamp}.txt`;
    downloadJsonFile(filename, cookies, true);
    showBanner(`Exported ${cookies.length} cookie(s) to ${filename}.`, 'success');
    await refreshAuditLogs();
  } catch (err) {
    showBanner(err.message, 'danger');
  }
}

async function copyAllCookiesJson() {
  try {
    const cookies = await rpc('APP_EXPORT_COOKIES', {});
    await navigator.clipboard.writeText(JSON.stringify(cookies));
    showBanner(`Copied ${cookies.length} cookie(s) in cookies.txt format to clipboard.`, 'success');
    await refreshAuditLogs();
  } catch (err) {
    showBanner(err.message, 'danger');
  }
}

async function exportFullBackupJson() {
  try {
    const bundle = await rpc('APP_EXPORT_BACKUP', {});
    const stamp = new Date().toISOString().slice(0, 10);
    const filename = `sessionvault-backup-${stamp}.txt`;
    downloadJsonFile(filename, bundle, false);
    showBanner(`Exported full backup to ${filename}.`, 'success');
    await refreshAuditLogs();
  } catch (err) {
    showBanner(err.message, 'danger');
  }
}

function handleBackupFileSelected(e) {
  const file = e.target.files?.[0];
  e.target.value = '';
  if (!file) return;

  const reader = new FileReader();
  reader.onload = async () => {
    let parsedBundle;
    try {
      parsedBundle = JSON.parse(String(reader.result || ''));
    } catch {
      showBanner('Selected file is not valid JSON (for example, corrupted line breaks inside strings).', 'danger');
      return;
    }

    try {
      const preview = await rpc('APP_PREVIEW_BACKUP', { bundle: parsedBundle });
      const box = el('backup-preview-box');
      box.classList.remove('hidden');
      box.innerHTML = `
        <div class="fw-600 mb-4">Ready to Import (${escapeHtml(preview.kind)})</div>
        <p class="muted text-12">
          Contains ${preview.profileCount} website origin(s), ${preview.sessionCount} session(s)${preview.cookieCount ? `, and ${preview.cookieCount} cookie(s)` : ''}.
        </p>
        <div class="chips-row my-8">
          ${preview.origins.slice(0, 20).map((o) => `<span class="chip mono">${escapeHtml(o)}</span>`).join('')}
          ${preview.origins.length > 20 ? `<span class="chip">+${preview.origins.length - 20} more</span>` : ''}
        </div>
        <div class="button-row">
          <button id="btn-confirm-import-exec" class="btn btn-primary btn-sm">Confirm &amp; Import</button>
          <button id="btn-cancel-import-preview" class="btn btn-subtle btn-sm">Cancel</button>
        </div>
      `;
      document.getElementById('btn-cancel-import-preview').addEventListener('click', () => {
        box.classList.add('hidden');
      });
      document.getElementById('btn-confirm-import-exec').addEventListener('click', async () => {
        const imported = await rpc('APP_IMPORT_BACKUP', {
          bundle: parsedBundle,
          userConfirmed: true,
        });
        box.classList.add('hidden');
        showBanner(`Imported ${imported.importedProfiles} profile(s) and ${imported.importedSessions} session(s).`, 'success');
        await refreshDashboard();
      });
    } catch (err) {
      showBanner(err.message, 'danger');
    }
  };
  reader.readAsText(file);
}

function openModal({ title, description, fieldsHtml = '', confirmLabel = 'Confirm', danger = false, wide = false, onConfirm }) {
  modalHandler = onConfirm;
  el('modal-title').textContent = title;
  el('modal-description').textContent = description;
  el('modal-fields').innerHTML = fieldsHtml;
  el('modal-card').classList.toggle('modal-wide', Boolean(wide));
  const confirmBtn = el('modal-confirm');
  confirmBtn.textContent = confirmLabel;
  confirmBtn.className = danger ? 'btn btn-danger' : 'btn btn-primary';
  el('modal-backdrop').classList.remove('hidden');
}

function closeModal() {
  modalHandler = null;
  el('modal-backdrop').classList.add('hidden');
  el('modal-card').classList.remove('modal-wide');
  el('modal-fields').innerHTML = '';
}

function showBanner(msg, tone = 'neutral') {
  const b = el('dash-banner');
  b.textContent = msg;
  b.className = `banner banner-${tone}`;
}
