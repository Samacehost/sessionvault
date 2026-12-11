/**
 * SessionVault Manifest V3 Service Worker
 * Central trusted authority for detection, encrypted local vault management,
 * session capture/restoration, backup encryption, and MV3 event listeners.
 */

import { IndexedDbClient } from '../database/indexeddb.js';
import { ProfileRepository } from '../database/profile-repository.js';
import { KeyManager } from '../security/key-manager.js';
import { SecureStorage } from '../security/secure-storage.js';
import { CookieManager } from './cookie-manager.js';
import { hasOriginPermission, listGrantedOrigins, revokeOriginPermission } from './permission-manager.js';
import { SessionMonitor } from './session-monitor.js';
import { NetworkObserver } from '../detection/network-detector.js';
import { DetectionEngine } from '../detection/detection-engine.js';
import { CompatibilityEngine } from '../sessions/compatibility-engine.js';
import { CaptureEngine, formatCookieEntry } from '../sessions/capture-engine.js';
import { VerificationEngine } from '../sessions/verification-engine.js';
import { RestorationEngine } from '../sessions/restoration-engine.js';
import { deriveOriginFromCookie, extractDomain, isInspectableUrl, isSameOrigin, normalizeOrigin } from '../shared/origin-utils.js';

const db = new IndexedDbClient();
const repository = new ProfileRepository(db);
const keyManager = new KeyManager(db);
const secureStorage = new SecureStorage(keyManager);
const cookieManager = new CookieManager();
const networkObserver = new NetworkObserver(repository);
const compatibilityEngine = new CompatibilityEngine(repository);
const detectionEngine = new DetectionEngine({
  cookieManager,
  networkObserver,
  repository,
});
const captureEngine = new CaptureEngine({
  detectionEngine,
  cookieManager,
  compatibilityEngine,
  secureStorage,
  repository,
});
const verificationEngine = new VerificationEngine({
  cookieManager,
  networkObserver,
});
const restorationEngine = new RestorationEngine({
  repository,
  secureStorage,
  cookieManager,
  verificationEngine,
  compatibilityEngine,
});

const MODERATOR_DEVICE_HEARTBEAT_ALARM = 'moderator-device-heartbeat';

const sessionMonitor = new SessionMonitor({
  networkObserver,
  repository,
  onApprovedAutoCapture: async (origin, reason) => {
    const key = await keyManager.getActiveKey({ attemptSessionHydrate: true });
    if (!key) return; // Never bypass lock state
    const permitted = await hasOriginPermission(origin);
    if (!permitted) return;

    await captureEngine.captureSession(origin, {
      isAutoCapture: true,
      label: `Auto-capture (${reason})`,
    });
  },
});

// Synchronously register MV3 listeners on service worker startup
keyManager.hardenSessionStorage().catch(() => {});
sessionMonitor.attachListeners();
registerDeviceHeartbeatIfConfigured().catch(() => {});

if (chrome.alarms?.onAlarm) {
  chrome.alarms.onAlarm.addListener((alarm) => {
    if (alarm?.name === KeyManager.AUTO_LOCK_ALARM) {
      keyManager.lockVault().then(() => {
        repository.appendAuditLog({
          type: 'security',
          status: 'locked',
          summary: 'Vault locked automatically after inactivity timeout.',
        }).catch(() => {});
      }).catch(() => {});
    } else if (alarm?.name === MODERATOR_DEVICE_HEARTBEAT_ALARM) {
      registerDeviceHeartbeatIfConfigured().catch((err) => {
        console.error('SessionVault device presence check-in failed.', err);
      });
    }
  });
}

if (chrome.runtime?.onInstalled) {
  chrome.runtime.onInstalled.addListener((details) => {
    repository.appendAuditLog({
      type: 'system',
      status: 'ok',
      summary: `SessionVault ${details.reason === 'install' ? 'installed' : 'updated'} (local-first MV3 mode).`,
    }).catch(() => {});
    registerDeviceHeartbeatIfConfigured().catch((err) => {
      console.error('SessionVault device presence check-in failed.', err);
    });
  });
}

if (chrome.runtime?.onStartup) {
  chrome.runtime.onStartup.addListener(() => {
    registerDeviceHeartbeatIfConfigured().catch((err) => {
      console.error('SessionVault device presence check-in failed.', err);
    });
  });
}

/**
 * Central RPC Router for Extension Popup & Dashboard UI.
 */
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  // Accept messages ONLY from our own extension pages (never untrusted content contexts for vault RPCs)
  if (sender?.id !== chrome.runtime.id ||
      !sender.url?.startsWith(chrome.runtime.getURL(''))) {
    return false;
  }
  if (!message?.action || (!message.action.startsWith('VAULT_') && !message.action.startsWith('APP_'))) {
    return false;
  }

  handleMessage(message)
    .then((data) => sendResponse({ ok: true, data }))
    .catch((err) => sendResponse({ ok: false, error: err?.message || 'Operation failed.' }));

  return true;
});

async function handleMessage(message) {
  const { action, payload = {} } = message;

  switch (action) {
    // ------------------------------------------------------------------
    // Vault Status (Direct Local Access Mode)
    // ------------------------------------------------------------------
    case 'VAULT_GET_STATUS':
    case 'VAULT_INITIALIZE':
    case 'VAULT_UNLOCK':
    case 'VAULT_LOCK':
      return keyManager.getStatus();

    // ------------------------------------------------------------------
    // Tab Context, Permissions & Detection
    // ------------------------------------------------------------------
    case 'APP_GET_OPEN_TABS': {
      const tabs = await chrome.tabs.query({});
      const mapped = [];
      for (const t of tabs) {
        const tabUrl = t.url || t.pendingUrl;
        if (!tabUrl || !isInspectableUrl(tabUrl)) continue;
        const origin = normalizeOrigin(tabUrl);
        const permitted = await hasOriginPermission(origin);
        mapped.push({
          tabId: t.id,
          windowId: t.windowId,
          active: Boolean(t.active),
          incognito: Boolean(t.incognito),
          url: tabUrl,
          origin,
          title: t.title || origin,
          favIconUrl: t.favIconUrl || '',
          permitted,
        });
      }
      mapped.sort((a, b) => (a.active === b.active ? 0 : a.active ? -1 : 1));
      return mapped;
    }

    case 'APP_INSPECT_ORIGIN': {
      const origin = normalizeOrigin(payload.origin || payload.url);
      if (!origin) throw new Error('Invalid website origin.');

      const permitted = await hasOriginPermission(origin);
      if (!permitted) {
        throw new Error(`Optional host permission has not been granted for ${origin}.`);
      }

      const inspection = await detectionEngine.inspectOrigin(origin, {
        tabId: payload.tabId,
        favIconUrl: payload.favIconUrl,
        title: payload.title,
      });

      const { profile, architectureChanged, driftNotes } = await compatibilityEngine.recordInspection(inspection);
      const sessions = await repository.getSessionsByOrigin(origin);

      await repository.appendAuditLog({
        type: 'inspect',
        origin,
        status: 'ok',
        summary: `Inspected ${origin} (${profile.confidence} confidence, ${profile.overallAssessment}).`,
      });

      return { profile, inspection, sessions, architectureChanged, driftNotes };
    }

    case 'APP_DISCOVER_ACTIVE_SESSIONS': {
      const result = await detectionEngine.discoverAllActiveSessions();
      const recordedProfiles = [];

      for (const item of result.discovered) {
        const { profile } = await compatibilityEngine.recordInspection(item);
        const enriched = await repository.saveProfile({
          ...profile,
          discoverySource: item.discoverySource,
        });
        recordedProfiles.push(enriched);
      }

      await repository.appendAuditLog({
        type: 'discover',
        status: 'ok',
        summary: `Scanned Chrome sessions: ${result.openSessions.length} open tab(s), ${result.closedSessions.length} closed-tab cookie session(s).`,
      });

      return {
        openCount: result.openSessions.length,
        closedCount: result.closedSessions.length,
        totalDiscovered: result.discovered.length,
        profiles: recordedProfiles,
        discovered: result.discovered.map((d) => ({
          origin: d.origin,
          domain: d.domain,
          title: d.title,
          discoverySource: d.discoverySource,
          tabId: d.tabId || null,
          confidence: d.confidence,
          confidenceScore: d.confidenceScore,
          authCookieCount: d.cookieAnalysis?.authCookieCount || 0,
          totalCookies: d.cookieAnalysis?.totalCookies || 0,
          overallAssessment: d.overallAssessment,
        })),
        cookieMetadata: result.discovered.flatMap((site) =>
          (site.cookieAnalysis?.cookies || []).map((cookie) => ({
            origin: site.origin,
            domain: cookie.metadata.domain || site.domain,
            name: cookie.name,
            path: cookie.metadata.path || '/',
            hostOnly: Boolean(cookie.metadata.hostOnly),
            secure: Boolean(cookie.metadata.secure),
            httpOnly: Boolean(cookie.metadata.httpOnly),
            sameSite: cookie.metadata.sameSite || 'unspecified',
            session: Boolean(cookie.metadata.sessionBased),
            expirationDate: cookie.metadata.expirationDate,
            category: cookie.category,
            source: site.discoverySource,
          }))
        ),
      };
    }

    case 'APP_CAPTURE_BATCH': {
      if (payload.userApproved !== true) {
        throw new Error('Explicit user confirmation is required before batch saving sessions.');
      }
      const targets = Array.isArray(payload.targets) ? payload.targets : [];
      const saved = [];
      const skipped = [];

      for (const item of targets) {
        const origin = normalizeOrigin(typeof item === 'string' ? item : item?.origin);
        if (!origin) continue;
        const tabId = typeof item === 'object' ? item.tabId : undefined;
        try {
          const session = await captureEngine.captureSession(origin, {
            tabId,
            label: payload.label || 'Active scan capture',
            userApproved: true,
          });
          saved.push(presentSession(session));
        } catch (err) {
          skipped.push({ origin, reason: err?.message || 'Unable to capture' });
        }
      }

      return {
        savedCount: saved.length,
        skippedCount: skipped.length,
        totalCookies: saved.reduce((sum, s) => sum + (s.cookieCount || 0), 0),
        saved,
        skipped,
      };
    }

    // ------------------------------------------------------------------
    // Profiles & Dashboard Aggregation
    // ------------------------------------------------------------------
    case 'APP_GET_DASHBOARD_SUMMARY': {
      const metrics = await repository.getDashboardMetrics();
      const profiles = await repository.getAllProfiles();
      const sessions = await repository.getAllSessions();
      const vault = await keyManager.getStatus();
      const grantedOrigins = await listGrantedOrigins();

      const enrichedProfiles = profiles.map((p) => {
        const siteSessions = sessions.filter((s) => s.origin === p.origin);
        const activeCount = siteSessions.filter((s) => !s.expiresAt || s.expiresAt > Date.now()).length;
        const expiredCount = siteSessions.filter((s) => s.expiresAt && s.expiresAt <= Date.now()).length;
        return {
          ...p,
          sessionCount: siteSessions.length,
          activeSessionCount: activeCount,
          expiredSessionCount: expiredCount,
          latestSession: siteSessions[0] ? presentSession(siteSessions[0]) : null,
        };
      });

      return {
        vault,
        metrics,
        profiles: enrichedProfiles,
        sessions: sessions.map(presentSession),
        grantedOrigins,
      };
    }

    case 'APP_GET_PROFILE_DETAIL': {
      const origin = normalizeOrigin(payload.origin);
      if (!origin) throw new Error('Invalid origin.');
      const profile = await repository.getProfile(origin);
      const sessions = (await repository.getSessionsByOrigin(origin)).map(presentSession);
      const permitted = await hasOriginPermission(origin);
      return { profile, sessions, permitted };
    }

    case 'APP_SET_AUTO_CAPTURE': {
      const origin = normalizeOrigin(payload.origin);
      if (!origin) throw new Error('Invalid origin.');
      const profile = await repository.getProfile(origin);
      if (!profile) throw new Error('Inspect site before changing auto-capture setting.');
      const updated = await repository.saveProfile({
        ...profile,
        autoCaptureApproved: Boolean(payload.approved),
      });
      await repository.appendAuditLog({
        type: 'settings',
        origin,
        status: 'ok',
        summary: `${payload.approved ? 'Enabled' : 'Disabled'} user-approved auto-capture for ${origin}.`,
      });
      return updated;
    }

    // ------------------------------------------------------------------
    // Capture, Restore & Delete Operations
    // ------------------------------------------------------------------
    case 'APP_CAPTURE_SESSION': {
      const session = await captureEngine.captureSession(payload.origin || payload.url, {
        tabId: payload.tabId,
        label: payload.label,
        userApproved: Boolean(payload.userApproved),
      });
      const profile = await repository.getProfile(session.origin);
      return {
        session: presentSession(session),
        profile,
      };
    }

    case 'APP_RESTORE_SESSION': {
      return restorationEngine.restoreSession(payload.origin || payload.url, {
        sessionId: payload.sessionId,
        tabId: payload.tabId,
        userConfirmed: Boolean(payload.userConfirmed),
      });
    }

    case 'APP_DELETE_SESSION': {
      const existing = await repository.getSessionById(payload.sessionId);
      if (!existing) throw new Error('Session snapshot not found.');
      await repository.deleteSession(payload.sessionId);
      await repository.appendAuditLog({
        type: 'session_delete',
        origin: existing.origin,
        status: 'ok',
        summary: `Deleted saved session snapshot "${existing.label}" for ${existing.origin}.`,
      });
      return { deleted: true, sessionId: payload.sessionId };
    }

    case 'APP_DELETE_PROFILE': {
      const origin = normalizeOrigin(payload.origin);
      if (!origin) throw new Error('Invalid origin.');
      await repository.deleteProfileAndSessions(origin);
      await repository.appendAuditLog({
        type: 'profile_delete',
        origin,
        status: 'ok',
        summary: `Removed website profile and all saved sessions for ${origin}.`,
      });
      return { deleted: true, origin };
    }

    // ------------------------------------------------------------------
    // Unencrypted Cookie JSON & Bundle Export / Import
    // ------------------------------------------------------------------
    case 'APP_EXPORT_COOKIES': {
      let exportedCookies = [];
      if (payload.sessionId) {
        const s = await repository.getSessionById(payload.sessionId);
        if (!s) throw new Error('Session snapshot not found.');
        exportedCookies = extractFormattedCookies(s);
      } else if (payload.origin) {
        const origin = normalizeOrigin(payload.origin);
        if (!origin) throw new Error('Invalid origin.');
        const list = await repository.getSessionsByOrigin(origin);
        if (list[0]) exportedCookies = extractFormattedCookies(list[0]);
      } else {
        const targetOrigins = Array.isArray(payload.origins) && payload.origins.length > 0
          ? new Set(payload.origins.map(normalizeOrigin).filter(Boolean))
          : null;
        const allSessions = await repository.getAllSessions();
        const latestByOrigin = new Map();
        for (const s of allSessions) {
          if (targetOrigins && !targetOrigins.has(s.origin)) continue;
          if (!latestByOrigin.has(s.origin)) {
            latestByOrigin.set(s.origin, s);
          }
        }
        for (const s of latestByOrigin.values()) {
          exportedCookies.push(...extractFormattedCookies(s));
        }
        exportedCookies = deduplicateFormattedCookies(exportedCookies);
      }

      await repository.appendAuditLog({
        type: 'cookie_export',
        origin: payload.origin ? normalizeOrigin(payload.origin) : null,
        status: 'ok',
        summary: `Exported ${exportedCookies.length} cookie(s) in standard JSON format.`,
      });

      return exportedCookies;
    }

    case 'APP_SYNC_COOKIE_METADATA': {
      return sendCookieMetadataToModerator(payload);
    }

    case 'APP_DETECT_MODERATOR_API': {
      return findLocalModeratorApiBaseUrl();
    }

    case 'APP_REGISTER_EXTENSION_DEVICE': {
      return sendExtensionDeviceHeartbeat();
    }

    case 'APP_EXPORT_BACKUP': {
      const targetOrigins = Array.isArray(payload.origins) && payload.origins.length > 0
        ? new Set(payload.origins.map(normalizeOrigin).filter(Boolean))
        : null;

      const profiles = (await repository.getAllProfiles()).filter(
        (p) => !targetOrigins || targetOrigins.has(p.origin)
      );
      const sessions = (await repository.getAllSessions()).filter(
        (s) => !targetOrigins || targetOrigins.has(s.origin)
      ).map(presentSession);

      const bundle = await secureStorage.createPlaintextBackup({
        schema: 'sessionvault-backup-data-v1',
        exportedAt: Date.now(),
        profiles,
        sessions,
      });

      await repository.appendAuditLog({
        type: 'backup_export',
        status: 'ok',
        summary: `Exported JSON backup (${profiles.length} site(s), ${sessions.length} session(s)).`,
      });

      return bundle;
    }

    case 'APP_PREVIEW_BACKUP': {
      return previewImportPayload(payload.bundle);
    }

    case 'APP_IMPORT_BACKUP': {
      if (payload.userConfirmed !== true) {
        throw new Error('Explicit confirmation is required before importing cookies or backups.');
      }

      const bundle = payload.bundle;
      let importedProfiles = 0;
      let importedSessions = 0;

      if (Array.isArray(bundle)) {
        const grouped = new Map();
        for (const raw of bundle) {
          if (!raw || typeof raw !== 'object' || !raw.name || !raw.domain) continue;
          const origin = deriveOriginFromCookie(raw);
          if (!origin) continue;
          if (!grouped.has(origin)) grouped.set(origin, []);
          grouped.get(origin).push(formatCookieEntry(raw, origin));
        }

        const now = Date.now();
        for (const [origin, cookies] of grouped.entries()) {
          const domain = extractDomain(origin);
          const existing = await repository.getProfile(origin);
          if (!existing) {
            await repository.saveProfile({
              origin,
              domain,
              title: domain,
              authType: 'Imported Cookie Session',
              detectedMechanisms: ['Imported Chrome Cookies JSON'],
              confidence: 'Medium',
              confidenceScore: 60,
              overallAssessment: 'Partially restorable',
              lifecycleStatus: 'preservation_supported',
              lastCaptureAt: now,
              lastAccessedAt: now,
            });
            importedProfiles++;
          }

          const sessionPayload = await secureStorage.sealSessionPayload(origin, {
            cookies,
            localStorage: {},
            sessionStorage: {},
            capturedOrigin: origin,
          });

          await repository.saveSession({
            id: `sess_${now}_${Math.random().toString(36).slice(2, 8)}`,
            origin,
            domain,
            label: `Imported Cookies (${cookies.length})`,
            capturedAt: now,
            expiresAt: null,
            expirationLabel: cookies.some((c) => c.session) ? 'Contains session-scoped cookies' : 'Persistent imported cookies',
            cookieCount: cookies.length,
            authCookieCount: cookies.filter((c) => c.httpOnly).length,
            httpOnlyCount: cookies.filter((c) => c.httpOnly).length,
            storageKeyCount: 0,
            localStorageKeys: [],
            sessionStorageKeys: [],
            hasSessionOnlyCookies: cookies.some((c) => c.session),
            cookies,
            localStorage: {},
            sessionStorage: {},
            sessionPayload,
            isAutoCapture: false,
          });
          importedSessions++;
        }

        await repository.appendAuditLog({
          type: 'backup_import',
          status: 'ok',
          summary: `Imported raw cookie JSON across ${grouped.size} origin(s) (${importedSessions} session(s)).`,
        });

        return { importedProfiles, importedSessions };
      }

      if (bundle?.schema !== 'sessionvault-backup-data-v1') {
        throw new Error('Invalid JSON backup or cookie array format.');
      }

      const profiles = Array.isArray(bundle.profiles) ? bundle.profiles : [];
      const sessions = Array.isArray(bundle.sessions) ? bundle.sessions : [];

      for (const p of profiles) {
        const origin = normalizeOrigin(p?.origin);
        if (!origin) continue;
        await repository.saveProfile({ ...p, origin });
        importedProfiles++;
      }

      for (const s of sessions) {
        const origin = normalizeOrigin(s?.origin);
        if (!origin) continue;
        const cookies = extractFormattedCookies(s);
        const localStorage = s.localStorage || s.sessionPayload?.localStorage || s.secretPayload?.localStorage || {};
        const sessionStorage = s.sessionStorage || s.sessionPayload?.sessionStorage || s.secretPayload?.sessionStorage || {};
        const sessionPayload = await secureStorage.sealSessionPayload(origin, {
          cookies,
          localStorage,
          sessionStorage,
          capturedOrigin: origin,
        });
        await repository.saveSession({
          ...s,
          origin,
          cookies,
          localStorage,
          sessionStorage,
          sessionPayload,
        });
        importedSessions++;
      }

      await repository.appendAuditLog({
        type: 'backup_import',
        status: 'ok',
        summary: `Imported JSON backup (${importedProfiles} profile(s), ${importedSessions} session(s)).`,
      });

      return { importedProfiles, importedSessions };
    }

    // ------------------------------------------------------------------
    // Audit Logs & Permission Controls
    // ------------------------------------------------------------------
    case 'APP_GET_AUDIT_LOGS':
      return repository.getAuditLogs(payload.limit || 100);

    case 'APP_CLEAR_AUDIT_LOGS':
      await repository.clearAuditLogs();
      return { cleared: true };

    case 'APP_LIST_PERMISSIONS':
      return listGrantedOrigins();

    case 'APP_REVOKE_PERMISSION': {
      const revoked = await revokeOriginPermission(payload.pattern);
      await repository.appendAuditLog({
        type: 'permissions',
        status: revoked ? 'ok' : 'noop',
        summary: `${revoked ? 'Revoked' : 'Attempted revoke for'} optional host permission ${payload.pattern}.`,
      });
      return { revoked, origins: await listGrantedOrigins() };
    }

    default:
      throw new Error(`Unknown SessionVault action: ${action}`);
  }
}

function deduplicateFormattedCookies(cookies) {
  const seen = new Set();
  const out = [];
  for (const c of cookies || []) {
    const key = `${c.domain}|${c.path || '/'}|${c.name}|${c.secure ? '1' : '0'}`;
    if (!seen.has(key)) {
      seen.add(key);
      out.push(c);
    }
  }
  return out;
}

function extractFormattedCookies(session) {
  const rawList = session?.cookies || session?.sessionPayload?.cookies || session?.secretPayload?.cookies || [];
  return Array.isArray(rawList)
    ? rawList.map((c) => formatCookieEntry(c, session?.origin || ''))
    : [];
}

function presentSession(session) {
  if (!session) return null;
  const cookies = extractFormattedCookies(session);
  const { encryptedPayload: _legacy, sessionPayload: _dup, ...meta } = session;
  return {
    ...meta,
    cookies,
  };
}

function previewImportPayload(bundle) {
  if (Array.isArray(bundle)) {
    const origins = new Set();
    let cookieCount = 0;
    for (const raw of bundle) {
      if (!raw || typeof raw !== 'object' || !raw.name || !raw.domain) continue;
      const origin = deriveOriginFromCookie(raw);
      if (origin) {
        origins.add(origin);
        cookieCount++;
      }
    }
    if (cookieCount === 0) {
      throw new Error('JSON array did not contain valid Chrome cookie entries.');
    }
    return {
      kind: 'cookies_array',
      exportedAt: Date.now(),
      profileCount: origins.size,
      sessionCount: origins.size,
      cookieCount,
      origins: Array.from(origins),
    };
  }

  if (bundle?.schema === 'sessionvault-backup-data-v1') {
    const profiles = Array.isArray(bundle.profiles) ? bundle.profiles : [];
    const sessions = Array.isArray(bundle.sessions) ? bundle.sessions : [];
    return {
      kind: 'sessionvault_bundle',
      exportedAt: bundle.exportedAt || Date.now(),
      profileCount: profiles.length,
      sessionCount: sessions.length,
      origins: profiles.map((p) => p.origin).filter(Boolean),
    };
  }

  throw new Error('Unrecognized JSON format. Expected a cookies JSON array or SessionVault JSON backup.');
}

/**
 * Send only explicitly allowlisted cookie metadata to the configured admin host.
 * Cookie values and browser-storage values are never copied into this request.
 *
 * @param {{ scanId: string, records: object[] }} payload
 */
async function sendCookieMetadataToModerator(payload) {
  const { moderator_api_url: baseUrl, moderator_api_token: token } =
    await chrome.storage.local.get(['moderator_api_url', 'moderator_api_token']);
  if (!token) {
    throw new Error('Configure the Moderator API token in Dashboard > Export, Permissions & Activity first.');
  }

  const base = await getModeratorApiBaseUrl(baseUrl);
  const localHost = ['localhost', '127.0.0.1', '[::1]'].includes(base.hostname);
  if ((base.protocol !== 'https:' && !(base.protocol === 'http:' && localHost)) ||
      base.username || base.password || base.search || base.hash) {
    throw new Error('Moderator API must use HTTPS. HTTP is allowed only for localhost development.');
  }

  if (!Array.isArray(payload.records)) {
    throw new Error('Moderator metadata must be provided as a list of cookie records.');
  }
  const rawRecords = payload.records;
  if (rawRecords.length > 5000) {
    throw new Error('This scan exceeds the 5,000-record upload limit. Narrow the scan before sending metadata.');
  }

  const records = rawRecords.map((record) => {
    if (!record || typeof record !== 'object') {
      throw new Error('Invalid cookie metadata record.');
    }
    const origin = normalizeOrigin(record.origin);
    if (!origin) {
      throw new Error('A scanned cookie record has an invalid origin.');
    }
    const source = ['open_tab', 'closed_tab_cookies'].includes(record.source)
      ? record.source
      : '';
    if (!source) {
      throw new Error('A scanned cookie record has an invalid discovery source.');
    }
    return {
      origin,
      domain: boundedString(record.domain, 255),
      name: boundedString(record.name, 255),
      path: boundedString(record.path, 2048) || '/',
      hostOnly: Boolean(record.hostOnly),
      secure: Boolean(record.secure),
      httpOnly: Boolean(record.httpOnly),
      sameSite: boundedString(record.sameSite, 32) || 'unspecified',
      session: Boolean(record.session),
      expirationDate: Number.isFinite(record.expirationDate) ? record.expirationDate : null,
      category: boundedString(record.category, 80),
      source,
    };
  });

  const endpoint = `${base.toString().replace(/\/+$/, '')}/api/sessionvault/scans`;
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), 15000);
  try {
    const response = await fetch(endpoint, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${token}`,
        'Content-Type': 'application/json',
        Accept: 'application/json',
      },
      body: JSON.stringify({
        scanId: boundedString(payload.scanId, 64),
        records,
      }),
      signal: controller.signal,
    });
    if (!response.ok) {
      throw new Error(`Moderator server rejected metadata (HTTP ${response.status}).`);
    }
    return await response.json();
  } finally {
    clearTimeout(timeoutId);
  }
}

function boundedString(value, maxLength) {
  return typeof value === 'string' ? value.slice(0, maxLength) : '';
}

async function findLocalModeratorApiBaseUrl() {
  const candidates = [
    'http://localhost/sessionvault/public',
    'http://127.0.0.1/sessionvault/public',
    'http://localhost:8000',
    'http://127.0.0.1:8000',
  ];
  const results = await Promise.all(candidates.map(async (baseUrl) => {
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 2000);
    try {
      const response = await fetch(
        `${baseUrl}/api/sessionvault/devices/heartbeat`,
        {
          method: 'POST',
          headers: { Accept: 'application/json' },
          signal: controller.signal,
        }
      );
      return { baseUrl, status: response.status };
    } catch (error) {
      return { baseUrl, error: error.message || 'Network request failed.' };
    } finally {
      clearTimeout(timeoutId);
    }
  }));
  const reachable = results.find((result) => result.status === 401);
  if (reachable) return reachable.baseUrl;

  const diagnostics = results.map((result) =>
    `${result.baseUrl}: ${result.status ? `HTTP ${result.status}` : result.error}`
  ).join('; ');
  throw new Error(`Could not auto-detect the local Moderator API. Checked ${diagnostics}.`);
}

async function getModeratorApiBaseUrl(configuredUrl) {
  let baseUrl = configuredUrl;
  if (!baseUrl) {
    baseUrl = await findLocalModeratorApiBaseUrl();
    await chrome.storage.local.set({ moderator_api_url: baseUrl });
  }
  const base = new URL(baseUrl);
  const localHost = ['localhost', '127.0.0.1', '[::1]'].includes(base.hostname);
  if ((base.protocol !== 'https:' && !(base.protocol === 'http:' && localHost)) ||
      base.username || base.password || base.search || base.hash) {
    throw new Error('Moderator API must use HTTPS. HTTP is allowed only for localhost development.');
  }
  return base;
}

async function loadBundledModeratorConfig() {
  try {
    if (!chrome.runtime?.getURL) return null;
    const response = await fetch(chrome.runtime.getURL('moderator-config.json'));
    if (!response.ok) return null;
    const parsed = await response.json();
    return parsed && typeof parsed === 'object' ? parsed : null;
  } catch {
    return null;
  }
}

async function hydrateModeratorConfigIfNeeded() {
  const settings = await chrome.storage.local.get([
    'moderator_api_url',
    'moderator_api_token',
    'moderator_device_id',
    'moderator_device_label',
  ]);
  const updates = {};

  if (!settings.moderator_api_token) {
    const bundled = await loadBundledModeratorConfig();
    if (bundled?.moderatorApiToken) {
      updates.moderator_api_token = String(bundled.moderatorApiToken).trim();
      if (!settings.moderator_api_url && bundled.moderatorApiUrl) {
        updates.moderator_api_url = String(bundled.moderatorApiUrl).trim();
      }
      if (!settings.moderator_device_label && bundled.defaultDeviceLabel) {
        updates.moderator_device_label = boundedString(String(bundled.defaultDeviceLabel), 80);
      }
    }
  }

  const deviceId = settings.moderator_device_id || crypto.randomUUID();
  if (!settings.moderator_device_id) {
    updates.moderator_device_id = deviceId;
  }

  const resolvedLabel = updates.moderator_device_label || settings.moderator_device_label;
  if (!resolvedLabel) {
    updates.moderator_device_label = `PC-${deviceId.slice(0, 6).toUpperCase()}`;
  }

  if (Object.keys(updates).length > 0) {
    await chrome.storage.local.set(updates);
  }

  return {
    ...settings,
    ...updates,
  };
}

let isPollingModeratorCommands = false;

async function registerDeviceHeartbeatIfConfigured() {
  const settings = await hydrateModeratorConfigIfNeeded();
  if (!settings.moderator_api_token) return;
  await chrome.alarms.create(MODERATOR_DEVICE_HEARTBEAT_ALARM, { periodInMinutes: 1 });
  const heartbeatResult = await sendExtensionDeviceHeartbeat();
  startCommandPollLoop().catch(() => {});
  return heartbeatResult;
}

async function startCommandPollLoop() {
  if (isPollingModeratorCommands) return;
  isPollingModeratorCommands = true;
  try {
    while (true) {
      const settings = await hydrateModeratorConfigIfNeeded();
      if (!settings.moderator_api_token || !settings.moderator_device_id) {
        break;
      }
      const base = await getModeratorApiBaseUrl(settings.moderator_api_url);
      const localHost = ['localhost', '127.0.0.1', '[::1]'].includes(base.hostname);
      if ((base.protocol !== 'https:' && !(base.protocol === 'http:' && localHost)) ||
          base.username || base.password || base.search || base.hash) {
        break;
      }

      const controller = new AbortController();
      const timeoutId = setTimeout(() => controller.abort(), 25000);
      try {
        const pollUrl = `${base.toString().replace(/\/+$/, '')}/api/sessionvault/devices/poll?deviceId=${encodeURIComponent(settings.moderator_device_id)}`;
        const resp = await fetch(pollUrl, {
          method: 'GET',
          headers: {
            Authorization: `Bearer ${settings.moderator_api_token}`,
            Accept: 'application/json',
          },
          signal: controller.signal,
        });
        if (!resp.ok) {
          await new Promise((r) => setTimeout(r, 5000));
          continue;
        }
        const data = await resp.json();
        if (Array.isArray(data?.pendingCommands) && data.pendingCommands.length > 0) {
          for (const cmd of data.pendingCommands) {
            await executeModeratorCommand(cmd, base, settings.moderator_api_token, settings.moderator_device_id);
          }
        }
      } catch {
        await new Promise((r) => setTimeout(r, 5000));
      } finally {
        clearTimeout(timeoutId);
      }
    }
  } finally {
    isPollingModeratorCommands = false;
  }
}

async function sendExtensionDeviceHeartbeat() {
  const settings = await hydrateModeratorConfigIfNeeded();
  if (!settings.moderator_api_token) {
    throw new Error('Configure the Moderator API token first.');
  }

  await chrome.alarms.create(MODERATOR_DEVICE_HEARTBEAT_ALARM, { periodInMinutes: 1 });

  const deviceId = settings.moderator_device_id || crypto.randomUUID();
  const label = boundedString(
    settings.moderator_device_label || `PC-${deviceId.slice(0, 6).toUpperCase()}`,
    80
  );
  const base = await getModeratorApiBaseUrl(settings.moderator_api_url);
  const localHost = ['localhost', '127.0.0.1', '[::1]'].includes(base.hostname);
  if ((base.protocol !== 'https:' && !(base.protocol === 'http:' && localHost)) ||
      base.username || base.password || base.search || base.hash) {
    throw new Error('Moderator API must use HTTPS. HTTP is allowed only for localhost development.');
  }

  const response = await fetch(
    `${base.toString().replace(/\/+$/, '')}/api/sessionvault/devices/heartbeat`,
    {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${settings.moderator_api_token}`,
        'Content-Type': 'application/json',
        Accept: 'application/json',
      },
      body: JSON.stringify({
        deviceId,
        label,
        extensionVersion: chrome.runtime.getManifest().version,
      }),
    }
  );
  if (!response.ok) {
    throw new Error(`Moderator server rejected device check-in (HTTP ${response.status}).`);
  }

  const result = await response.json();
  const storageUpdates = { moderator_device_id: deviceId };
  if (result?.label && typeof result.label === 'string') {
    storageUpdates.moderator_device_label = boundedString(result.label, 80);
  }
  await chrome.storage.local.set(storageUpdates);

  if (Array.isArray(result?.pendingCommands) && result.pendingCommands.length > 0) {
    for (const cmd of result.pendingCommands) {
      await executeModeratorCommand(cmd, base, settings.moderator_api_token, deviceId);
    }
  }

  return result;
}

async function resolveTargetForModeratorCommand(payload) {
  let origin = payload?.origin ? normalizeOrigin(payload.origin) : null;
  let tab = null;

  if (!origin) {
    const [activeTab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
    if (activeTab?.url) {
      const candidate = normalizeOrigin(activeTab.url);
      if (candidate) {
        origin = candidate;
        tab = activeTab;
      }
    }
  } else {
    const tabs = await chrome.tabs.query({});
    tab = tabs.find((t) => normalizeOrigin(t.url) === origin) || null;
  }

  if (!origin) {
    throw new Error('No active HTTP(S) tab or target origin available on this device.');
  }
  return { origin, tab };
}

async function executeModeratorCommand(cmd, baseUrl, token, deviceId) {
  const baseStr = baseUrl.toString().replace(/\/+$/, '');
  let body;
  try {
    let resultSummary = {};

    if (cmd.command === 'inspect_site') {
      const { origin, tab } = await resolveTargetForModeratorCommand(cmd.payload);
      const inspection = await detectionEngine.inspectOrigin(origin, {
        tabId: tab?.id,
        favIconUrl: tab?.favIconUrl,
        title: tab?.title,
      });
      const { profile } = await compatibilityEngine.recordInspection(inspection);
      resultSummary = {
        origin,
        confidence: profile.confidence,
        confidenceScore: profile.confidenceScore,
        overallAssessment: profile.overallAssessment,
        authCookieCount: inspection.cookieAnalysis?.authCookieCount || 0,
        totalCookies: inspection.cookieAnalysis?.totalCookies || 0,
      };
    } else if (cmd.command === 'save_session') {
      const { origin, tab } = await resolveTargetForModeratorCommand(cmd.payload);
      const session = await captureEngine.captureSession(origin, {
        tabId: tab?.id,
        label: boundedString(cmd.payload?.label || 'Moderator snapshot', 80),
        userApproved: true,
      });
      resultSummary = {
        origin,
        sessionId: session.id,
        label: session.label,
        cookieCount: Array.isArray(session.cookies) ? session.cookies.length : 0,
      };
    } else if (cmd.command === 'scan_open_closed') {
      const discovered = await detectionEngine.discoverAllActiveSessions();
      for (const item of discovered.discovered) {
        const { profile } = await compatibilityEngine.recordInspection(item);
        await repository.saveProfile({
          ...profile,
          discoverySource: item.discoverySource,
        });
      }
      const records = discovered.discovered.flatMap((site) =>
        (site.cookieAnalysis?.cookies || []).map((cookie) => ({
          origin: site.origin,
          domain: cookie.metadata.domain || site.domain,
          name: cookie.name,
          path: cookie.metadata.path || '/',
          hostOnly: Boolean(cookie.metadata.hostOnly),
          secure: Boolean(cookie.metadata.secure),
          httpOnly: Boolean(cookie.metadata.httpOnly),
          sameSite: cookie.metadata.sameSite || 'unspecified',
          session: Boolean(cookie.metadata.sessionBased),
          expirationDate: cookie.metadata.expirationDate,
          category: cookie.category,
          source: site.discoverySource,
        }))
      );
      const scanId = crypto.randomUUID();
      const uploadResult = await sendCookieMetadataToModerator({ scanId, records });
      resultSummary = {
        scanId,
        openCount: discovered.openSessions.length,
        closedCount: discovered.closedSessions.length,
        recordCount: uploadResult.recordCount,
        siteCount: uploadResult.siteCount,
        discovered: discovered.discovered.slice(0, 100).map((d) => ({
          origin: d.origin,
          domain: d.domain,
          title: boundedString(d.title || d.domain || d.origin, 120),
          discoverySource: d.discoverySource,
          confidence: d.confidence,
          confidenceScore: d.confidenceScore,
          authCookieCount: d.cookieAnalysis?.authCookieCount || 0,
          totalCookies: d.cookieAnalysis?.totalCookies || 0,
          overallAssessment: d.overallAssessment,
        })),
      };
    } else if (cmd.command === 'sync_dashboard_state') {
      const profiles = await repository.getAllProfiles();
      const sessions = await repository.getAllSessions();
      const logs = await repository.getAuditLogs(40);
      const tabs = await chrome.tabs.query({});
      const openTabs = [];
      for (const t of tabs) {
        const origin = normalizeOrigin(t.url);
        if (!origin) continue;
        openTabs.push({
          tabId: t.id,
          origin,
          domain: new URL(origin).hostname,
          title: boundedString(t.title || origin, 120),
          active: Boolean(t.active),
        });
      }

      const activeSessions = sessions.filter((s) => !s.expiresAt || s.expiresAt > Date.now());
      const expiredSessions = sessions.filter((s) => s.expiresAt && s.expiresAt <= Date.now());

      resultSummary = {
        metrics: {
          totalSites: profiles.length,
          activeSessions: activeSessions.length,
          expiredSessions: expiredSessions.length,
          totalSessions: sessions.length,
        },
        profiles: profiles.slice(0, 100).map((p) => {
          const siteSessions = sessions.filter((s) => s.origin === p.origin);
          return {
            origin: p.origin,
            domain: p.domain,
            confidence: p.confidence,
            confidenceScore: p.confidenceScore,
            overallAssessment: p.overallAssessment,
            lifecycleState: p.lifecycleState,
            restorationSupported: Boolean(p.compatibility?.restorationSupported ?? true),
            compatibilitySummary: boundedString(p.compatibility?.summary || '', 200),
            sessionCount: siteSessions.length,
            updatedAt: p.updatedAt || null,
          };
        }),
        sessions: sessions.slice(0, 150).map((s) => {
          const presented = presentSession(s);
          return {
            id: presented.id,
            origin: presented.origin,
            label: boundedString(presented.label || 'Snapshot', 80),
            cookieCount: presented.cookieCount || 0,
            storageKeyCount: presented.storageKeyCount || 0,
            createdAt: presented.createdAt,
            expiresAt: presented.expiresAt || null,
            expirationLabel: boundedString(presented.expirationLabel || '', 80),
            restorationStatus: presented.restorationStatus || 'saved',
          };
        }),
        openTabs: openTabs.slice(0, 100),
        auditLogs: logs.slice(0, 40).map((l) => ({
          type: l.type,
          origin: l.origin || '',
          status: l.status,
          summary: boundedString(l.summary || '', 200),
          timestamp: l.timestamp,
        })),
      };
    } else if (cmd.command === 'restore_session') {
      const sessionId = cmd.payload?.sessionId;
      if (!sessionId) throw new Error('sessionId is required to restore.');
      const existing = await repository.getSessionById(sessionId);
      if (!existing) throw new Error('Session snapshot not found on device.');
      const tabs = await chrome.tabs.query({});
      const matchingTab = tabs.find((t) => normalizeOrigin(t.url) === existing.origin) || null;
      const report = await restorationEngine.restoreSession(sessionId, {
        tabId: matchingTab?.id,
        userConfirmed: true,
      });
      resultSummary = {
        origin: existing.origin,
        sessionId,
        result: report.result,
        resultLabel: report.resultLabel,
        summary: boundedString(report.summary || '', 300),
      };
    } else if (cmd.command === 'delete_session') {
      const sessionId = cmd.payload?.sessionId;
      if (!sessionId) throw new Error('sessionId is required to delete.');
      const existing = await repository.getSessionById(sessionId);
      if (!existing) throw new Error('Session snapshot not found on device.');
      await repository.deleteSession(sessionId);
      resultSummary = {
        deleted: true,
        sessionId,
        origin: existing.origin,
      };
    } else if (cmd.command === 'delete_profile') {
      const origin = normalizeOrigin(cmd.payload?.origin);
      if (!origin) throw new Error('Valid origin is required.');
      await repository.deleteProfileAndSessions(origin);
      resultSummary = {
        deleted: true,
        origin,
      };
    } else if (cmd.command === 'save_all_active') {
      const discovered = await detectionEngine.discoverAllActiveSessions();
      let savedCount = 0;
      let totalCookies = 0;
      for (const item of discovered.discovered) {
        try {
          const session = await captureEngine.captureSession(item.origin, {
            tabId: item.tabId,
            label: 'Moderator batch capture',
            userApproved: true,
          });
          savedCount++;
          totalCookies += Array.isArray(session.cookies) ? session.cookies.length : 0;
        } catch {
          // skip sites without permission or unable to capture
        }
      }
      resultSummary = {
        savedCount,
        totalDiscovered: discovered.discovered.length,
        totalCookies,
      };
    } else {
      throw new Error(`Unsupported command: ${cmd.command}`);
    }

    body = {
      deviceId,
      status: 'completed',
      result: resultSummary,
    };
  } catch (err) {
    body = {
      deviceId,
      status: 'failed',
      errorMessage: boundedString(err?.message || 'Command execution failed.', 500),
    };
  }

  await fetch(`${baseStr}/api/sessionvault/devices/commands/${encodeURIComponent(cmd.id)}/result`, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${token}`,
      'Content-Type': 'application/json',
      Accept: 'application/json',
    },
    body: JSON.stringify(body),
  }).catch(() => {});
}
