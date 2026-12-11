/**
 * SessionVault Popup Controller (Direct Unencrypted Local Access Mode)
 * Coordinates direct user-gesture permission requests, multi-tab inspection,
 * session capture, standard Chrome cookie JSON copy/export, and verified restoration.
 */

import { hasOriginPermission, requestOriginPermission } from '../background/permission-manager.js';
import { extractDomain, isInspectableUrl, normalizeOrigin } from '../shared/origin-utils.js';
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

let currentTab = null;
let currentOrigin = null;
let currentPermitted = false;
let currentProfileDetail = null;
let sessionChoices = [];
let selectedOriginChoice = null;
let pendingConfirmAction = null;

document.addEventListener('DOMContentLoaded', async () => {
  await initTheme();
  bindEvents();
  await refreshAll();
});

function bindEvents() {
  el('btn-theme').addEventListener('click', () => toggleTheme());

  el('btn-open-dashboard').addEventListener('click', () => {
    chrome.tabs.create({ url: chrome.runtime.getURL('dashboard/dashboard.html') });
  });

  el('open-tab-select').addEventListener('change', async () => {
    const chosenOrigin = el('open-tab-select').value;
    const chosen = sessionChoices.find((t) => t.origin === chosenOrigin);
    if (!chosen) return;
    selectedOriginChoice = chosen.origin;
    currentTab = chosen.tabId
      ? { id: chosen.tabId, url: chosen.url, title: chosen.title, favIconUrl: chosen.favIconUrl }
      : null;
    currentOrigin = chosen.origin;
    currentPermitted = await hasOriginPermission(currentOrigin);
    currentProfileDetail = await rpc('APP_GET_PROFILE_DETAIL', { origin: currentOrigin });
    renderCurrentSite();
  });

  el('btn-popup-scan-all').addEventListener('click', async () => {
    const btn = el('btn-popup-scan-all');
    btn.disabled = true;
    btn.textContent = 'Scanning...';
    try {
      const res = await rpc('APP_DISCOVER_ACTIVE_SESSIONS');
      showBanner(
        res.totalDiscovered > 0
          ? `Found ${res.totalDiscovered} active session(s): ${res.openCount} open tab(s), ${res.closedCount} closed-tab cookie session(s). No data was exported or sent to the hosted dashboard.`
          : 'Found 0 active sessions across open and closed tabs. No data was exported or sent to the hosted dashboard.',
        res.totalDiscovered > 0 ? 'success' : 'warning'
      );
      await refreshAll(res.discovered);
    } catch (err) {
      showBanner(err.message, 'danger');
    } finally {
      btn.disabled = false;
      btn.textContent = 'Scan Open & Closed';
    }
  });

  el('btn-inspect').addEventListener('click', async () => {
    if (!currentOrigin) return;
    clearBanner();
    const btn = el('btn-inspect');
    btn.disabled = true;
    btn.textContent = 'Inspecting...';

    try {
      if (!currentPermitted) {
        const perm = await requestOriginPermission(currentOrigin);
        if (!perm.granted) {
          showBanner('Host permission denied. Cannot inspect website without user access grant.', 'warning');
          return;
        }
        currentPermitted = true;
      }

      const res = await rpc('APP_INSPECT_ORIGIN', {
        origin: currentOrigin,
        tabId: currentTab?.id,
        favIconUrl: currentTab?.favIconUrl || '',
        title: currentTab?.title || '',
      });

      const msg = res.architectureChanged
        ? `Profile refreshed. Auth architecture drift detected (${res.driftNotes.join('; ')}).`
        : 'Website authentication architecture inspected.';
      showBanner(msg, res.architectureChanged ? 'warning' : 'success');
      await refreshAll();
    } catch (err) {
      showBanner(err.message, 'danger');
    } finally {
      btn.disabled = false;
      btn.textContent = currentPermitted ? 'Inspect Site' : 'Grant Access & Inspect';
    }
  });

  el('btn-capture').addEventListener('click', () => {
    if (!currentOrigin) return;
    openConfirmation({
      title: 'Save Current Session',
      message: `Capture cookies (in standard cookie JSON format) and identified auth storage keys for ${currentOrigin}.`,
      showLabelInput: true,
      proceedLabel: 'Save Session',
      onConfirm: async (label) => {
        if (!currentPermitted) {
          const perm = await requestOriginPermission(currentOrigin);
          if (!perm.granted) throw new Error('Host permission denied.');
          currentPermitted = true;
        }
        const res = await rpc('APP_CAPTURE_SESSION', {
          origin: currentOrigin,
          tabId: currentTab?.id,
          label,
          userApproved: true,
        });
        showBanner(
          `Saved snapshot (${res.session.cookieCount} cookies, ${res.session.storageKeyCount} storage entries).`,
          'success'
        );
        await refreshAll();
      },
    });
  });

  el('btn-restore').addEventListener('click', () => {
    if (!currentOrigin) return;
    const sessionId = el('snapshot-select').value;
    const snap = currentProfileDetail?.sessions?.find((s) => s.id === sessionId);
    const expiryInfo = formatExpiryStatus(snap?.expiresAt, snap?.expirationLabel);

    openConfirmation({
      title: 'Restore Saved Session',
      message: `Restore cookies & storage for ${currentOrigin} (${snap?.label || 'latest'}) and reload tab to verify authentication status.${expiryInfo.expired ? ' Warning: saved cookies appear expired.' : ''}`,
      showLabelInput: false,
      proceedLabel: 'Restore & Verify',
      onConfirm: async () => {
        if (!currentPermitted) {
          const perm = await requestOriginPermission(currentOrigin);
          if (!perm.granted) throw new Error('Host permission is required to restore session.');
        }
        const report = await rpc('APP_RESTORE_SESSION', {
          origin: currentOrigin,
          sessionId,
          tabId: currentTab?.id,
          userConfirmed: true,
        });
        showBanner(`${report.resultLabel}: ${report.summary}`, getResultTone(report.result));
        await refreshAll();
      },
    });
  });

  el('btn-copy-cookies').addEventListener('click', async () => {
    try {
      const sessionId = el('snapshot-select').value;
      const cookies = await rpc('APP_EXPORT_COOKIES', { sessionId });
      await navigator.clipboard.writeText(JSON.stringify(cookies));
      showBanner(`Copied ${cookies.length} cookie(s) as JSON to clipboard.`, 'success');
    } catch (err) {
      showBanner(err.message, 'danger');
    }
  });

  el('btn-export-cookies').addEventListener('click', async () => {
    try {
      const sessionId = el('snapshot-select').value;
      const cookies = await rpc('APP_EXPORT_COOKIES', { sessionId });
      const domain = extractDomain(currentOrigin) || 'site';
      downloadJsonFile(`${domain}-cookies.txt`, cookies, true);
      showBanner(`✓ Exported ${cookies.length} cookie(s) as ${domain}-cookies.txt & synced to Admin Dashboard.`, 'success');
    } catch (err) {
      showBanner(err.message, 'danger');
    }
  });

  el('btn-confirm-cancel').addEventListener('click', closeConfirmation);

  el('btn-confirm-proceed').addEventListener('click', async () => {
    if (!pendingConfirmAction) return;
    const btn = el('btn-confirm-proceed');
    const label = el('confirm-label-input').value.trim();
    btn.disabled = true;
    try {
      await pendingConfirmAction(label);
      closeConfirmation();
    } catch (err) {
      showBanner(err.message, 'danger');
    } finally {
      btn.disabled = false;
    }
  });
}

async function refreshAll(discoveredOverride = null) {
  const [activeTab] = await chrome.tabs.query({ active: true, currentWindow: true });
  const openTabs = await rpc('APP_GET_OPEN_TABS');
  const summary = await rpc('APP_GET_DASHBOARD_SUMMARY');

  const choiceMap = new Map();
  for (const t of openTabs) {
    if (!choiceMap.has(t.origin) || t.active) {
      choiceMap.set(t.origin, {
        origin: t.origin,
        domain: extractDomain(t.origin),
        tabId: t.tabId,
        url: t.url,
        title: t.title || t.origin,
        favIconUrl: t.favIconUrl || '',
        active: Boolean(t.active),
        source: 'open_tab',
      });
    }
  }

  const closedSourceList = Array.isArray(discoveredOverride)
    ? discoveredOverride
    : (summary.profiles || []).filter((p) => p.discoverySource === 'closed_tab_cookies');

  for (const item of closedSourceList) {
    if (!item?.origin || choiceMap.has(item.origin)) continue;
    choiceMap.set(item.origin, {
      origin: item.origin,
      domain: item.domain || extractDomain(item.origin),
      tabId: item.tabId || null,
      url: `${item.origin}/`,
      title: item.title || item.domain || item.origin,
      favIconUrl: item.favIconUrl || '',
      active: false,
      source: item.discoverySource || 'closed_tab_cookies',
    });
  }

  sessionChoices = Array.from(choiceMap.values());

  const activeUrl = activeTab?.url || activeTab?.pendingUrl;
  let chosen = null;

  if (selectedOriginChoice) {
    chosen = sessionChoices.find((t) => t.origin === selectedOriginChoice) || null;
  }
  if (!chosen && activeUrl && isInspectableUrl(activeUrl)) {
    const activeOrigin = normalizeOrigin(activeUrl);
    chosen = sessionChoices.find((t) => t.origin === activeOrigin) || {
      origin: activeOrigin,
      domain: extractDomain(activeOrigin),
      tabId: activeTab.id,
      url: activeUrl,
      title: activeTab.title || activeUrl,
      favIconUrl: activeTab.favIconUrl || '',
      active: true,
      source: 'open_tab',
    };
  }
  if (!chosen && sessionChoices.length > 0) {
    chosen = sessionChoices[0];
  }

  renderOpenTabPicker(chosen?.origin || null);

  if (chosen && chosen.origin) {
    selectedOriginChoice = chosen.origin;
    currentTab = chosen.tabId
      ? { id: chosen.tabId, url: chosen.url, title: chosen.title, favIconUrl: chosen.favIconUrl }
      : null;
    currentOrigin = chosen.origin;
    currentPermitted = await hasOriginPermission(currentOrigin);
    currentProfileDetail = await rpc('APP_GET_PROFILE_DETAIL', { origin: currentOrigin });
  } else {
    currentTab = null;
    currentOrigin = null;
    currentPermitted = false;
    currentProfileDetail = null;
  }

  renderCurrentSite();
  renderFooterStats(summary.metrics);
}

function renderOpenTabPicker(activeSelectionOrigin) {
  const wrap = el('open-tab-picker');
  const select = el('open-tab-select');
  if (!sessionChoices || sessionChoices.length === 0) {
    wrap.classList.add('hidden');
    return;
  }
  wrap.classList.remove('hidden');
  select.innerHTML = sessionChoices.map((t) => {
    const selected = t.origin === activeSelectionOrigin ? ' selected' : '';
    const tag = t.active ? '[Active] ' : (t.source === 'closed_tab_cookies' ? '[Closed Session] ' : '[Open Tab] ');
    return `<option value="${escapeHtml(t.origin)}"${selected}>${escapeHtml(tag + (t.title || t.origin))} — ${escapeHtml(t.origin)}</option>`;
  }).join('');
}

function renderCurrentSite() {
  const avatar = el('site-avatar');
  const domainEl = el('site-domain');
  const originEl = el('site-origin');
  const permPill = el('permission-pill');
  const inspectBtn = el('btn-inspect');
  const captureBtn = el('btn-capture');
  const profileSummary = el('profile-summary');
  const uninspectedNote = el('uninspected-note');
  const restoreBox = el('restore-box');

  if (!currentOrigin) {
    avatar.textContent = '—';
    domainEl.textContent = 'No open web tabs';
    originEl.textContent = 'Open an http/https site or open Dashboard';
    permPill.textContent = 'Unavailable';
    permPill.className = 'pill pill-neutral';
    inspectBtn.disabled = true;
    captureBtn.disabled = true;
    profileSummary.classList.add('hidden');
    uninspectedNote.classList.add('hidden');
    restoreBox.classList.add('hidden');
    return;
  }

  const domain = extractDomain(currentOrigin);
  domainEl.textContent = domain;
  originEl.textContent = currentOrigin;

  if (currentTab?.favIconUrl && currentTab.favIconUrl.startsWith('http')) {
    avatar.innerHTML = `<img src="${escapeHtml(currentTab.favIconUrl)}" alt="" />`;
  } else {
    avatar.textContent = getDomainInitial(domain);
  }

  permPill.textContent = currentPermitted ? 'Access Granted' : 'No Site Access';
  permPill.className = currentPermitted ? 'pill pill-success' : 'pill pill-warning';
  inspectBtn.disabled = false;
  inspectBtn.textContent = currentPermitted ? 'Inspect Site' : 'Grant Access & Inspect';
  captureBtn.disabled = false;

  const profile = currentProfileDetail?.profile;
  const sessions = currentProfileDetail?.sessions || [];

  if (!profile) {
    profileSummary.classList.add('hidden');
    uninspectedNote.classList.remove('hidden');
    restoreBox.classList.add('hidden');
    return;
  }

  uninspectedNote.classList.add('hidden');
  profileSummary.classList.remove('hidden');

  el('summary-assessment').textContent = profile.overallAssessment || 'Unknown';
  el('summary-confidence').textContent = `${profile.confidence || 'None'} (${profile.confidenceScore || 0}%)`;
  const badge = getLifecycleBadge(profile.lifecycleStatus);
  el('summary-lifecycle').innerHTML = `<span class="pill pill-${badge.tone}">${escapeHtml(badge.label)}</span>`;
  el('summary-sessions').textContent = String(sessions.length);

  const mechs = (profile.detectedMechanisms || []).slice(0, 6);
  el('mechanisms-wrap').innerHTML = mechs.length
    ? mechs.map((m) => `<span class="chip">${escapeHtml(m)}</span>`).join('')
    : '<span class="muted">No auth mechanisms detected yet</span>';

  const caps = profile.preservationCapabilities || {};
  el('capabilities-compact').innerHTML = [
    ['Cookies', caps.cookies?.label || 'Unknown'],
    ['LocalStorage', caps.localStorage?.label || 'Unknown'],
    ['CSRF', caps.csrf?.label || 'Unknown'],
    ['Server Session', caps.serverSessionValidity?.label || 'Cannot be guaranteed'],
  ].map(([k, v]) => `<div class="cap-item"><span>${escapeHtml(k)}</span><strong>${escapeHtml(v)}</strong></div>`).join('');

  if (sessions.length > 0) {
    restoreBox.classList.remove('hidden');
    el('snapshot-select').innerHTML = sessions.map((s) => {
      const exp = formatExpiryStatus(s.expiresAt, 'Session-scoped');
      const prefix = exp.expired ? '[Expired] ' : '';
      return `<option value="${escapeHtml(s.id)}">${escapeHtml(prefix + s.label)} (${s.cookieCount}c)</option>`;
    }).join('');
  } else {
    restoreBox.classList.add('hidden');
  }
}

function renderFooterStats(metrics) {
  if (!metrics) return;
  el('stat-sites').textContent = String(metrics.totalSavedWebsites || 0);
  el('stat-active').textContent = String(metrics.activeSavedProfiles || 0);
  el('stat-expired').textContent = String(metrics.expiredSessions || 0);
  el('stat-sync').textContent = formatDateTime(metrics.lastActivityAt);
}

function openConfirmation({ title, message, showLabelInput, proceedLabel, onConfirm }) {
  pendingConfirmAction = onConfirm;
  el('confirm-title').textContent = title;
  el('confirm-message').textContent = message;
  el('btn-confirm-proceed').textContent = proceedLabel || 'Confirm';
  el('confirm-label-input').value = '';
  el('confirm-label-wrap').classList.toggle('hidden', !showLabelInput);
  el('confirm-box').classList.remove('hidden');
}

function closeConfirmation() {
  pendingConfirmAction = null;
  el('confirm-box').classList.add('hidden');
}

function showBanner(msg, tone = 'neutral') {
  const banner = el('status-banner');
  banner.textContent = msg;
  banner.className = `banner banner-${tone}`;
}

function clearBanner() {
  el('status-banner').classList.add('hidden');
}
