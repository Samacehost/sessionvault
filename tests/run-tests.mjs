/**
 * SessionVault Verification Suite
 * Tests MV3 manifest integrity, cryptographic security, origin isolation,
 * detection heuristics, and session capture/restoration/verification logic.
 */

import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { KeyManager } from '../security/key-manager.js';
import { SecureStorage } from '../security/secure-storage.js';
import { ProfileRepository } from '../database/profile-repository.js';
import { CookieManager } from '../background/cookie-manager.js';
import {
  buildCookieRestoreUrl,
  cookieAppliesToOrigin,
  cookieDomainMatchesHost,
  deriveOriginFromCookie,
  getRegistrableDomain,
  isSameOrigin,
  normalizeOrigin,
  originToHostPattern,
  originToPermissionPatterns,
} from '../shared/origin-utils.js';
import { SessionMonitor } from '../background/session-monitor.js';
import { inspectJwtMetadata } from '../shared/state-helpers.js';
import { analyzeCookies, assessCookieRestorability } from '../detection/cookie-detector.js';
import { analyzeStorage } from '../detection/storage-detector.js';
import { analyzeCsrf } from '../detection/csrf-detector.js';
import { analyzeTokens } from '../detection/token-detector.js';
import { analyzeNetworkAndBehavior } from '../detection/network-detector.js';
import { computeConfidenceProfile } from '../detection/confidence-engine.js';
import { CaptureEngine, formatCookieEntry } from '../sessions/capture-engine.js';
import { VerificationEngine } from '../sessions/verification-engine.js';
import { RestorationEngine } from '../sessions/restoration-engine.js';
import { CompatibilityEngine } from '../sessions/compatibility-engine.js';
import { DetectionEngine } from '../detection/detection-engine.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, '..');

/**
 * Minimal deterministic in-memory IndexedDbClient mock for testing repository & engines.
 */
class MockDbClient {
  constructor() {
    this.stores = new Map();
  }
  ensureStore(name) {
    if (!this.stores.has(name)) this.stores.set(name, new Map());
    return this.stores.get(name);
  }
  keyPathFor(storeName) {
    return storeName === 'profiles' || storeName === 'observations' ? 'origin' : 'id';
  }
  async get(storeName, key) {
    return this.ensureStore(storeName).get(key);
  }
  async getAll(storeName) {
    return Array.from(this.ensureStore(storeName).values());
  }
  async getByIndex(storeName, indexName, value) {
    return Array.from(this.ensureStore(storeName).values()).filter((r) => r[indexName] === value);
  }
  async put(storeName, record) {
    const kp = this.keyPathFor(storeName);
    this.ensureStore(storeName).set(record[kp], structuredClone(record));
    return record;
  }
  async delete(storeName, key) {
    this.ensureStore(storeName).delete(key);
  }
  async clear(storeName) {
    this.ensureStore(storeName).clear();
  }
}

function makeSampleJwt(payloadObj) {
  const b64u = (obj) =>
    Buffer.from(JSON.stringify(obj), 'utf8').toString('base64url');
  return `${b64u({ alg: 'HS256', typ: 'JWT' })}.${b64u(payloadObj)}.sig_part_abc123`;
}

async function runTests() {
  let passed = 0;
  async function test(name, fn) {
    await fn();
    passed++;
    console.log(`PASS  ${name}`);
  }

  // 1. Manifest & static asset checks
  await test('Manifest V3 validity & referenced files exist', async () => {
    const manifestPath = path.join(rootDir, 'manifest.json');
    const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
    assert.equal(manifest.manifest_version, 3);
    assert.equal(manifest.background.type, 'module');
    assert.ok(Array.isArray(manifest.host_permissions));
    assert.ok(manifest.host_permissions.includes('https://*/*'));
    assert.ok(manifest.host_permissions.includes('http://*/*'));
    assert.ok(!manifest.permissions.includes('<all_urls>'));

    const pathsToCheck = [
      manifest.background.service_worker,
      manifest.action.default_popup,
      ...Object.values(manifest.icons),
      'dashboard/dashboard.html',
      'dashboard/dashboard.js',
      'content/inspector.js',
      'content/storage-inspector.js',
    ];
    for (const rel of pathsToCheck) {
      assert.ok(fs.existsSync(path.join(rootDir, rel)), `Missing file: ${rel}`);
    }

    // Ensure no inline scripts, inline onclick handlers, or CSP-violating inline style attributes exist in UI files
    for (const [htmlFile, jsFile] of [
      ['popup/popup.html', 'popup/popup.js'],
      ['dashboard/dashboard.html', 'dashboard/dashboard.js'],
    ]) {
      const html = fs.readFileSync(path.join(rootDir, htmlFile), 'utf8');
      const js = fs.readFileSync(path.join(rootDir, jsFile), 'utf8');
      assert.ok(!/\sonclick=/i.test(html), `Inline onclick found in ${htmlFile}`);
      assert.ok(!/\sstyle="/i.test(html), `Inline style attribute found in ${htmlFile}`);
      assert.ok(!/\sstyle="/i.test(js), `Inline style attribute found in template inside ${jsFile}`);

      const staticIds = [...new Set([...js.matchAll(/el\('([^']+)'\)/g)].map((m) => m[1]))];
      for (const id of staticIds) {
        assert.ok(html.includes(`id="${id}"`), `Missing DOM id="${id}" in ${htmlFile} referenced by ${jsFile}`);
      }
    }

    const serviceWorker = fs.readFileSync(path.join(rootDir, 'background/service-worker.js'), 'utf8');
    const downloadHelper = fs.readFileSync(path.join(rootDir, 'shared/ui-helpers.js'), 'utf8');
    const popupHtml = fs.readFileSync(path.join(rootDir, 'popup/popup.html'), 'utf8');
    const dashboardHtml = fs.readFileSync(path.join(rootDir, 'dashboard/dashboard.html'), 'utf8');
    const metadataSender = serviceWorker.slice(serviceWorker.indexOf('async function sendCookieMetadataToModerator'));
    assert.ok(serviceWorker.includes("case 'APP_SYNC_COOKIE_METADATA'"));
    assert.ok(!serviceWorker.includes('syncExportToCentralServer'));
    assert.ok(!serviceWorker.includes('invite.swiftvtu.com'));
    assert.ok(!serviceWorker.includes('APP_EXPORT_DISCOVERED_COOKIES'));
    assert.ok(!metadataSender.includes('record.value'));
    assert.ok(!metadataSender.includes('cookies:'));
    assert.ok(!downloadHelper.includes('APP_SYNC_CENTRAL_EXPORT'));
    assert.ok(!popupHtml.includes('Export Scan'));
    assert.ok(!dashboardHtml.includes('Export Scan'));
  });

  // 2. Origin & RFC 6265 cookie isolation tests
  await test('Strict origin validation & cookie domain matching rejects suffix spoofing', async () => {
    assert.equal(normalizeOrigin('HTTPS://Example.COM:8443/app/home?a=1'), 'https://example.com:8443');
    assert.equal(originToHostPattern('http://localhost:8000/dashboard'), 'http://localhost/*');
    assert.equal(originToHostPattern('https://app.example.com:8443', true), 'https://*.app.example.com/*');
    assert.equal(getRegistrableDomain('mail.google.com'), 'google.com');
    assert.equal(getRegistrableDomain('app.portal.example.co.uk'), 'example.co.uk');
    assert.deepEqual(originToPermissionPatterns('https://mail.google.com'), [
      'https://mail.google.com/*',
      'https://*.google.com/*',
      'http://*.google.com/*',
    ]);
    assert.equal(normalizeOrigin('chrome://extensions'), null);
    assert.equal(normalizeOrigin('javascript:alert(1)'), null);

    assert.equal(cookieDomainMatchesHost('.example.com', 'app.example.com', false), true);
    assert.equal(cookieDomainMatchesHost('.example.com', 'evil-example.com', false), false);
    assert.equal(cookieDomainMatchesHost('example.com', 'app.example.com', true), false);

    assert.equal(
      cookieAppliesToOrigin({ name: 'sid', domain: 'example.com', secure: true, hostOnly: true }, 'http://example.com'),
      false
    );
    assert.equal(
      buildCookieRestoreUrl({ name: '__Host-sid', domain: 'example.com', path: '/', secure: true, hostOnly: true }, 'https://example.com'),
      'https://example.com/'
    );
  });

  // 3. Direct Local Access Storage & Cookie JSON Schema formatting checks
  await test('SecureStorage validates origin boundaries in direct plaintext mode without passphrase gates', async () => {
    const db = new MockDbClient();
    const km = new KeyManager(db);
    const status = await km.getStatus();
    assert.equal(status.unlocked, true);
    assert.equal(status.encryptionEnabled, false);

    const ss = new SecureStorage(km);
    const sealed = await ss.sealSessionPayload('https://a.example', { cookies: [{ name: 'sid', value: 'v1' }] });
    assert.equal(sealed.encrypted, false);
    assert.equal(sealed.cookies[0].value, 'v1');

    const unsealed = await ss.unsealSessionPayload('https://a.example', sealed);
    assert.equal(unsealed.cookies[0].value, 'v1');

    await assert.rejects(
      () => ss.unsealSessionPayload('https://b.example', sealed),
      /mismatch|cross-origin/i
    );

    const formatted = formatCookieEntry({
      domain: '.google.com',
      name: 'SNID',
      value: 'abc123',
      hostOnly: false,
      path: '/verify',
      secure: true,
      httpOnly: true,
      sameSite: 'lax',
      session: true,
    }, 'https://google.com');

    assert.deepEqual(Object.keys(formatted), [
      'url', 'domain', 'name', 'value', 'hostOnly', 'path',
      'secure', 'httpOnly', 'sameSite', 'session', 'expirationDate',
    ]);
    assert.equal(formatted.url, 'https://google.com/verify');
    assert.equal(formatted.expirationDate, 0);
    assert.equal(deriveOriginFromCookie(formatted), 'https://google.com');
  });

  // 4. Detection Engine intelligence tests
  await test('Detection Engine scores multi-factor cookie/token/CSRF/storage evidence accurately without secret leaks', async () => {
    const jwt = makeSampleJwt({ sub: 'user_99', exp: Math.floor(Date.now() / 1000) + 3600, iat: Math.floor(Date.now() / 1000) });
    const jwtMeta = inspectJwtMetadata(jwt);
    assert.equal(jwtMeta.isJwt, true);
    assert.equal(jwtMeta.isExpired, false);
    assert.equal(JSON.stringify(jwtMeta).includes('sig_part_abc123'), false);

    const cookies = [
      {
        name: 'PHPSESSID',
        value: '8a9f2d4b1c7e3a5f9b0d2c4e6a8f1b3d',
        domain: 'app.example.com',
        path: '/',
        hostOnly: true,
        httpOnly: true,
        secure: true,
        sameSite: 'lax',
        session: true,
      },
      {
        name: 'XSRF-TOKEN',
        value: 'a98bc76de54fa321b09c8d7e6f5a4b3c',
        domain: 'app.example.com',
        path: '/',
        hostOnly: true,
        httpOnly: false,
        secure: true,
        sameSite: 'lax',
        session: false,
        expirationDate: Math.floor(Date.now() / 1000) + 7200,
      },
      {
        name: '_ga',
        value: 'GA1.1.123456.789',
        domain: '.example.com',
        path: '/',
        hostOnly: false,
        httpOnly: false,
        secure: false,
        sameSite: 'unspecified',
        session: false,
        expirationDate: Math.floor(Date.now() / 1000) + 86400,
      },
      // Name-bait low entropy non-HttpOnly cookie should NOT get High confidence
      {
        name: 'session_banner',
        value: '1',
        domain: 'app.example.com',
        path: '/',
        hostOnly: true,
        httpOnly: false,
        secure: false,
        sameSite: 'lax',
        session: true,
      },
    ];

    const cookieAnalysis = analyzeCookies(cookies, 'https://app.example.com');
    const phpCookie = cookieAnalysis.cookies.find((c) => c.name === 'PHPSESSID');
    const baitCookie = cookieAnalysis.cookies.find((c) => c.name === 'session_banner');
    assert.equal(phpCookie.isLikelyAuth, true);
    assert.equal(phpCookie.confidence, 'High');
    assert.notEqual(baitCookie.confidence, 'High');

    // Verify no raw cookie values appear in serialized cookie analysis
    assert.equal(JSON.stringify(cookieAnalysis).includes('8a9f2d4b1c7e3a5f9b0d2c4e6a8f1b3d'), false);

    const storageAnalysis = analyzeStorage(
      {
        origin: 'https://app.example.com',
        localStorage: {
          available: true,
          totalKeys: 2,
          entries: [
            { key: 'auth_token', structure: { length: 120, entropy: 4.5, shape: 'jwt', jsonKeys: [], jwt: jwtMeta } },
            { key: 'ui_theme', structure: { length: 4, entropy: 2.0, shape: 'opaque', jsonKeys: [], jwt: null } },
          ],
        },
        sessionStorage: { available: true, totalKeys: 0, entries: [] },
        indexedDb: { available: true, databases: [] },
      },
      'https://app.example.com'
    );
    assert.equal(storageAnalysis.localStorage.authEntries.length, 1);

    const networkAnalysis = analyzeNetworkAndBehavior(
      { authHeaderSchemes: ['Bearer'], csrfHeaders: ['X-XSRF-TOKEN'] },
      { csrfMetaNames: ['csrf-token'], csrfInputNames: [], hasLogoutControl: true }
    );
    const csrfAnalysis = analyzeCsrf(cookieAnalysis, { csrfMetaNames: ['csrf-token'], csrfInputNames: [] }, networkAnalysis);
    assert.equal(csrfAnalysis.present, true);
    assert.equal(csrfAnalysis.restorationGuaranteed, false);

    const tokenAnalysis = analyzeTokens(cookieAnalysis, storageAnalysis, networkAnalysis);
    assert.equal(tokenAnalysis.hasJwt, true);
    assert.equal(tokenAnalysis.hasBearerAuth, true);

    const profile = computeConfidenceProfile({
      cookieAnalysis,
      storageAnalysis,
      tokenAnalysis,
      csrfAnalysis,
      networkAnalysis,
    });
    assert.equal(profile.confidence, 'High');
    assert.equal(profile.overallAssessment, 'Partially restorable');
    assert.equal(profile.preservationCapabilities.csrf.label, 'Not guaranteed');
    assert.equal(profile.preservationCapabilities.serverSessionValidity.label, 'Cannot be guaranteed');
  });

  await test('Cookie restorability enforces __Host- and SameSite=None rules', async () => {
    const validHost = assessCookieRestorability(
      { name: '__Host-session', domain: 'example.com', path: '/', secure: true, hostOnly: true, session: true },
      'https://example.com'
    );
    assert.equal(validHost.supported, true);

    const invalidHost = assessCookieRestorability(
      { name: '__Host-session', domain: '.example.com', path: '/app', secure: true, hostOnly: false, session: true },
      'https://example.com'
    );
    assert.equal(invalidHost.supported, false);

    const invalidSameSite = assessCookieRestorability(
      { name: 'sid', domain: 'example.com', path: '/', secure: false, sameSite: 'no_restriction', hostOnly: true, session: true },
      'https://example.com'
    );
    assert.equal(invalidSameSite.supported, false);
  });

  // 5. End-to-end Capture -> Encrypted Storage -> Restore -> Verification flow with mocked Chrome APIs
  await test('CaptureEngine requires consent and RestorationEngine verifies authenticated vs expired states', async () => {
    const db = new MockDbClient();
    const repo = new ProfileRepository(db);

    const cookieStore = [
      {
        name: 'laravel_session',
        value: 'eyJpdiI6IjEyMzQ1Njc4OTAiLCJ2YWx1ZSI6InNlY3JldF9wYXlsb2FkX3Rva2VuIn0=',
        domain: 'portal.example.com',
        path: '/',
        hostOnly: true,
        httpOnly: true,
        secure: true,
        sameSite: 'lax',
        session: false,
        expirationDate: Math.floor(Date.now() / 1000) + 3600,
      },
    ];

    let pageAuthMode = 'authenticated';
    let fakeTabUrl = 'https://portal.example.com/dashboard';
    const localStoragePage = { auth_jwt: makeSampleJwt({ sub: 'u1', exp: Math.floor(Date.now() / 1000) + 3600 }) };

    const mockChrome = {
      permissions: {
        contains: async () => true,
        getAll: async () => ({ origins: ['https://portal.example.com/*'] }),
      },
      cookies: {
        getAll: async () => cookieStore.slice(),
        set: async (details) => {
          const updated = {
            ...details,
            domain: details.domain || 'portal.example.com',
            hostOnly: !details.domain,
            session: !details.expirationDate,
          };
          const idx = cookieStore.findIndex((c) => c.name === details.name);
          if (idx >= 0) cookieStore[idx] = updated;
          else cookieStore.push(updated);
          return updated;
        },
      },
      scripting: {
        executeScript: async ({ files }) => {
          if (files[0] === 'content/inspector.js') {
            return [{
              result: {
                origin: 'https://portal.example.com',
                pathname: pageAuthMode === 'authenticated' ? '/dashboard' : '/login',
                title: 'Portal',
                hasPasswordField: pageAuthMode !== 'authenticated',
                hasLogoutControl: pageAuthMode === 'authenticated',
                hasUserIndicator: pageAuthMode === 'authenticated',
                hasMfaCue: pageAuthMode === 'mfa',
                hasCaptchaCue: false,
                csrfMetaNames: [],
                csrfInputNames: [],
              },
            }];
          }
          if (files[0] === 'content/storage-inspector.js') {
            return [{
              result: {
                origin: 'https://portal.example.com',
                localStorage: {
                  available: true,
                  totalKeys: 1,
                  entries: [{
                    key: 'auth_jwt',
                    structure: { length: 100, entropy: 4.4, shape: 'jwt', jsonKeys: [], jwt: inspectJwtMetadata(localStoragePage.auth_jwt) },
                  }],
                },
                sessionStorage: { available: true, totalKeys: 0, entries: [] },
                indexedDb: { available: true, databases: [] },
              },
            }];
          }
          return [{ result: null }];
        },
      },
      tabs: {
        get: async (id) => ({ id, url: fakeTabUrl, title: 'Portal', favIconUrl: '' }),
        query: async () => [{ id: 7, url: fakeTabUrl, title: 'Portal', active: true }],
        update: async (id, upd) => ({ id, url: upd.url || fakeTabUrl }),
        reload: async () => {},
        onUpdated: {
          addListener: (cb) => setTimeout(() => cb(7, { status: 'complete' }), 5),
          removeListener: () => {},
        },
        sendMessage: async (_id, msg) => {
          if (msg.action === 'SV_CAPTURE_STORAGE') {
            return { ok: true, origin: 'https://portal.example.com', localStorage: { ...localStoragePage }, sessionStorage: {} };
          }
          if (msg.action === 'SV_RESTORE_STORAGE') {
            Object.assign(localStoragePage, msg.payload.localStorage);
            return { ok: true, restoredLocal: Object.keys(msg.payload.localStorage).length, restoredSession: 0 };
          }
          return null;
        },
      },
      storage: {
        session: {
          setAccessLevel: async () => {},
          get: async () => ({}),
          set: async () => {},
          remove: async () => {},
        },
      },
      alarms: { create: async () => {}, clear: async () => {} },
    };

    const km = new KeyManager(db, mockChrome);
    const ss = new SecureStorage(km);
    const cm = new CookieManager(mockChrome);
    const netObs = { loadState: async () => null };
    const compat = new CompatibilityEngine(repo);
    const det = new DetectionEngine({ cookieManager: cm, networkObserver: netObs, repository: repo, chromeApi: mockChrome });
    const cap = new CaptureEngine({ detectionEngine: det, cookieManager: cm, compatibilityEngine: compat, secureStorage: ss, repository: repo, chromeApi: mockChrome });
    const ver = new VerificationEngine({ cookieManager: cm, networkObserver: netObs, chromeApi: mockChrome });
    const resEngine = new RestorationEngine({ repository: repo, secureStorage: ss, cookieManager: cm, verificationEngine: ver, compatibilityEngine: compat, chromeApi: mockChrome });

    // Capture rejected without explicit approval
    await assert.rejects(() => cap.captureSession('https://portal.example.com', {}), /consent|confirmation/i);

    // Approved capture stores unencrypted cookies directly in exact cookies.txt JSON format
    const captured = await cap.captureSession('https://portal.example.com', { userApproved: true, tabId: 7, label: 'Main' });
    assert.equal(captured.cookieCount, 1);
    assert.equal(captured.storageKeyCount, 1);
    assert.equal(captured.cookies[0].url, 'https://portal.example.com/');
    assert.equal(captured.cookies[0].name, 'laravel_session');
    assert.equal(captured.cookies[0].value, 'eyJpdiI6IjEyMzQ1Njc4OTAiLCJ2YWx1ZSI6InNlY3JldF9wYXlsb2FkX3Rva2VuIn0=');
    assert.equal(captured.cookies[0].httpOnly, true);

    // Simulate cookies cleared by browser close, then restore & verify
    cookieStore.length = 0;
    const restoredOk = await resEngine.restoreSession('https://portal.example.com', { sessionId: captured.id, tabId: 7, userConfirmed: true });
    assert.equal(restoredOk.result, 'successfully_restored');

    // Simulate server revoking session and forcing login redirect
    pageAuthMode = 'login';
    fakeTabUrl = 'https://portal.example.com/login';
    const revokedOutcome = await resEngine.restoreSession('https://portal.example.com', { sessionId: captured.id, tabId: 7, userConfirmed: true });
    assert.equal(revokedOutcome.result, 'session_revoked');

    // Simulate MFA prompt -> requires_user_intervention
    pageAuthMode = 'mfa';
    fakeTabUrl = 'https://portal.example.com/mfa';
    const mfaOutcome = await resEngine.restoreSession('https://portal.example.com', { sessionId: captured.id, tabId: 7, userConfirmed: true });
    assert.equal(mfaOutcome.result, 'requires_user_intervention');
  });

  await test('SessionMonitor gates webRequest listeners by granted host permissions & uses valid ResourceType filters', async () => {
    const allowedResourceTypes = new Set([
      'csp_report', 'font', 'image', 'main_frame', 'media', 'object', 'other',
      'ping', 'script', 'stylesheet', 'sub_frame', 'webbundle', 'websocket', 'xmlhttprequest',
    ]);
    let granted = [];
    const capturedFilters = [];
    const registerStub = () => ({
      addListener: (_cb, filter) => {
        capturedFilters.push(filter);
        for (const t of filter.types || []) {
          assert.ok(allowedResourceTypes.has(t), `Invalid Chrome ResourceType: ${t}`);
        }
      },
      removeListener: () => {},
    });

    const monitor = new SessionMonitor({
      networkObserver: {},
      repository: {},
      chromeApi: {
        permissions: {
          getAll: async () => ({ origins: granted }),
          onAdded: { addListener: () => {} },
          onRemoved: { addListener: () => {} },
        },
        webRequest: {
          onBeforeSendHeaders: registerStub(),
          onHeadersReceived: registerStub(),
          onBeforeRedirect: registerStub(),
        },
        cookies: { onChanged: { addListener: () => {} } },
      },
    });

    monitor.attachListeners();
    await monitor.syncWebRequestListeners();
    assert.equal(capturedFilters.length, 0);

    granted = ['https://example.com/*'];
    await monitor.syncWebRequestListeners();
    assert.equal(capturedFilters.length, 3);
    assert.deepEqual(capturedFilters[0].urls, ['https://example.com/*']);
  });

  await test('DetectionEngine.discoverAllActiveSessions discovers open SPA tabs and closed-tab auth cookies while filtering expired/trackers', async () => {
    const db = new MockDbClient();
    const repo = new ProfileRepository(db);
    const nowSec = Math.floor(Date.now() / 1000);
    const spaJwt = makeSampleJwt({ sub: 'spa_user', exp: nowSec + 3600 });

    const allStoreCookies = [
      // Active closed-tab session with unexpired HttpOnly auth cookie
      {
        name: 'sid',
        value: 'closed_active_session_token_99887766',
        domain: 'mail.example.net',
        path: '/',
        hostOnly: true,
        httpOnly: true,
        secure: true,
        sameSite: 'lax',
        session: false,
        expirationDate: nowSec + 7200,
      },
      // Closed domain whose auth cookie is already expired -> must be filtered out
      {
        name: 'laravel_session',
        value: 'expired_payload_1234567890',
        domain: 'old.example.org',
        path: '/',
        hostOnly: true,
        httpOnly: true,
        secure: true,
        sameSite: 'lax',
        session: false,
        expirationDate: nowSec - 600,
      },
      // Closed domain with only tracker/analytics cookie -> must be filtered out
      {
        name: '_ga',
        value: 'GA1.2.123456789.1700000000',
        domain: '.analytics-only.com',
        path: '/',
        hostOnly: false,
        httpOnly: false,
        secure: false,
        sameSite: 'lax',
        session: false,
        expirationDate: nowSec + 86400,
      },
    ];

    const matchCookieFilter = (cookie, details = {}) => {
      const cleanCookieHost = String(cookie.domain || '').replace(/^\./, '').toLowerCase();
      if (details.url) {
        const host = new URL(details.url).hostname.toLowerCase();
        return host === cleanCookieHost || (!cookie.hostOnly && host.endsWith(`.${cleanCookieHost}`));
      }
      if (details.domain) {
        const target = String(details.domain).replace(/^\./, '').toLowerCase();
        return target === cleanCookieHost || (!cookie.hostOnly && target.endsWith(`.${cleanCookieHost}`));
      }
      return true;
    };

    const mockChrome = {
      permissions: {
        contains: async () => true,
        getAll: async () => ({ origins: ['https://*/*', 'http://*/*'] }),
      },
      cookies: {
        getAllStores: async () => [{ id: '0', tabIds: [11] }],
        getAll: async (details = {}) => allStoreCookies.filter((c) => matchCookieFilter(c, details)),
      },
      tabs: {
        query: async () => [
          { id: 11, url: 'https://spa.example.com/workspace', title: 'SPA Workspace', active: true, favIconUrl: '' },
        ],
        get: async (id) => ({ id, url: 'https://spa.example.com/workspace', title: 'SPA Workspace', favIconUrl: '' }),
      },
      scripting: {
        executeScript: async ({ files }) => {
          if (files[0] === 'content/inspector.js') {
            return [{
              result: {
                origin: 'https://spa.example.com',
                pathname: '/workspace',
                title: 'SPA Workspace',
                hasPasswordField: false,
                hasLogoutControl: true,
                hasUserIndicator: true,
                hasMfaCue: false,
                hasCaptchaCue: false,
                csrfMetaNames: [],
                csrfInputNames: [],
              },
            }];
          }
          if (files[0] === 'content/storage-inspector.js') {
            return [{
              result: {
                origin: 'https://spa.example.com',
                localStorage: {
                  available: true,
                  totalKeys: 1,
                  entries: [{
                    key: 'access_token',
                    structure: {
                      length: spaJwt.length,
                      entropy: 4.5,
                      shape: 'jwt',
                      jsonKeys: [],
                      jwt: inspectJwtMetadata(spaJwt),
                    },
                  }],
                },
                sessionStorage: { available: true, totalKeys: 0, entries: [] },
                indexedDb: { available: true, databases: [] },
              },
            }];
          }
          return [{ result: null }];
        },
      },
    };

    const cm = new CookieManager(mockChrome);
    const det = new DetectionEngine({
      cookieManager: cm,
      networkObserver: { loadState: async () => null },
      repository: repo,
      chromeApi: mockChrome,
    });

    const result = await det.discoverAllActiveSessions();
    assert.equal(result.openSessions.length, 1);
    assert.equal(result.openSessions[0].origin, 'https://spa.example.com');
    assert.equal(result.openSessions[0].discoverySource, 'open_tab');
    assert.equal(result.openSessions[0].cookieAnalysis.totalCookies, 0);
    assert.equal(result.openSessions[0].storageAnalysis.localStorage.authEntries.length, 1);

    assert.equal(result.closedSessions.length, 1);
    assert.equal(result.closedSessions[0].origin, 'https://mail.example.net');
    assert.equal(result.closedSessions[0].discoverySource, 'closed_tab_cookies');
    assert.equal(result.closedSessions[0].cookieAnalysis.authCookieCount, 1);

    const discoveredOrigins = result.discovered.map((d) => d.origin);
    assert.deepEqual(discoveredOrigins, ['https://spa.example.com', 'https://mail.example.net']);
    assert.ok(!discoveredOrigins.includes('https://old.example.org'));
    assert.ok(!discoveredOrigins.includes('https://analytics-only.com'));
  });

  await test('CaptureEngine.collectCookiesForTargets exports combined deduplicated open & closed scan cookies in cookies.txt schema', async () => {
    const db = new MockDbClient();
    const repo = new ProfileRepository(db);
    const nowSec = Math.floor(Date.now() / 1000);

    const storeCookies = [
      {
        storeId: '0',
        name: 'app_sid',
        value: 'token_open_app_123456',
        domain: 'app.example.com',
        path: '/',
        hostOnly: true,
        httpOnly: true,
        secure: true,
        sameSite: 'lax',
        session: false,
        expirationDate: nowSec + 3600,
      },
      {
        storeId: '0',
        name: '_ga',
        value: 'GA1.1.9999999.1700000000',
        domain: '.example.com',
        path: '/',
        hostOnly: false,
        httpOnly: false,
        secure: false,
        sameSite: 'lax',
        session: false,
        expirationDate: nowSec + 86400,
      },
      {
        storeId: '0',
        name: 'org_sso',
        value: 'shared_parent_sso_abcdef',
        domain: '.example.com',
        path: '/',
        hostOnly: false,
        httpOnly: true,
        secure: true,
        sameSite: 'none',
        session: true,
      },
      {
        storeId: '0',
        name: 'sid',
        value: 'closed_mail_token_654321',
        domain: 'mail.example.net',
        path: '/',
        hostOnly: true,
        httpOnly: true,
        secure: true,
        sameSite: 'lax',
        session: false,
        expirationDate: nowSec + 7200,
      },
      {
        storeId: '0',
        name: 'old_tok',
        value: 'expired_closed_cookie',
        domain: 'mail.example.net',
        path: '/',
        hostOnly: true,
        httpOnly: true,
        secure: true,
        sameSite: 'lax',
        session: false,
        expirationDate: nowSec - 120,
      },
    ];

    const matchCookie = (cookie, details = {}) => {
      const cleanHost = String(cookie.domain || '').replace(/^\./, '').toLowerCase();
      if (details.url) {
        const h = new URL(details.url).hostname.toLowerCase();
        return h === cleanHost || (!cookie.hostOnly && h.endsWith(`.${cleanHost}`));
      }
      if (details.domain) {
        const d = String(details.domain).replace(/^\./, '').toLowerCase();
        return d === cleanHost || (!cookie.hostOnly && d.endsWith(`.${cleanHost}`));
      }
      return true;
    };

    const mockChrome = {
      permissions: { contains: async () => true, getAll: async () => ({ origins: ['https://*/*', 'http://*/*'] }) },
      cookies: {
        getAllStores: async () => [{ id: '0', tabIds: [1] }],
        getAll: async (details = {}) => storeCookies.filter((c) => matchCookie(c, details)),
      },
      tabs: { get: async (id) => ({ id, url: 'https://app.example.com/', title: 'App' }) },
    };

    const cm = new CookieManager(mockChrome);
    const km = new KeyManager(db, mockChrome);
    const ss = new SecureStorage(km);
    const compat = new CompatibilityEngine(repo);
    const det = new DetectionEngine({
      cookieManager: cm,
      networkObserver: { loadState: async () => null },
      repository: repo,
      chromeApi: mockChrome,
    });
    const cap = new CaptureEngine({
      detectionEngine: det,
      cookieManager: cm,
      compatibilityEngine: compat,
      secureStorage: ss,
      repository: repo,
      chromeApi: mockChrome,
    });

    const out = await cap.collectCookiesForTargets([
      { origin: 'https://app.example.com', tabId: 1, discoverySource: 'open_tab' },
      { origin: 'https://spa.example.org', tabId: 2, discoverySource: 'open_tab' },
      { origin: 'https://example.com', discoverySource: 'closed_tab_cookies' },
      { origin: 'https://mail.example.net', discoverySource: 'closed_tab_cookies' },
    ]);

    assert.equal(out.cookieOriginCount, 3);
    assert.deepEqual(out.zeroCookieOrigins, ['https://spa.example.org']);
    assert.deepEqual(out.cookies.map((c) => c.name), ['app_sid', 'org_sso', 'sid']);

    const expectedKeys = [
      'url', 'domain', 'name', 'value', 'hostOnly', 'path',
      'secure', 'httpOnly', 'sameSite', 'session', 'expirationDate',
    ];
    for (const c of out.cookies) {
      assert.deepEqual(Object.keys(c), expectedKeys);
    }
    assert.equal(out.cookies[1].session, true);
    assert.equal(out.cookies[1].expirationDate, 0);
  });

  console.log(`\nAll ${passed} SessionVault test suites passed.`);
}

runTests().catch((err) => {
  console.error('TEST FAILURE:', err);
  process.exit(1);
});
