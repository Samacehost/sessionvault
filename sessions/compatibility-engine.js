/**
 * Website Compatibility Engine
 * Maintains persistent per-origin behavioral profiles, architecture drift alerts,
 * observed expiration behavior, and known restoration limitations.
 */

import { ASSESSMENT_LEVELS, PROFILE_STATUSES } from '../shared/constants.js';
import { extractDomain, normalizeOrigin } from '../shared/origin-utils.js';

export class CompatibilityEngine {
  /**
   * @param {import('../database/profile-repository.js').ProfileRepository} repository
   */
  constructor(repository) {
    this.repository = repository;
  }

  /**
   * Build or update a compatibility & authentication profile after site inspection.
   * Detects authentication architecture changes over time.
   *
   * @param {object} inspection
   * @returns {Promise<{ profile: object, architectureChanged: boolean, driftNotes: string[] }>}
   */
  async recordInspection(inspection) {
    const origin = normalizeOrigin(inspection.origin);
    if (!origin) throw new Error('Invalid origin for compatibility recording.');

    const existing = await this.repository.getProfile(origin);
    const driftNotes = [];
    let architectureChanged = false;

    if (existing?.detectedMechanisms) {
      const prevSet = new Set(existing.detectedMechanisms);
      const currSet = new Set(inspection.detectedMechanisms || []);
      const added = [...currSet].filter((m) => !prevSet.has(m));
      const removed = [...prevSet].filter((m) => !currSet.has(m));

      if (added.length > 0 || removed.length > 0) {
        architectureChanged = true;
        if (added.length) driftNotes.push(`New mechanism(s): ${added.join(', ')}`);
        if (removed.length) driftNotes.push(`No longer observed: ${removed.join(', ')}`);
      }
    }

    const supportedMethods = [];
    const unsupportedMechanisms = [];
    const knownLimitations = new Set(existing?.knownLimitations || []);

    const caps = inspection.preservationCapabilities || {};
    if (caps.cookies?.status === 'supported' || caps.cookies?.status === 'partial') {
      supportedMethods.push('Cookies (Chrome Cookies API)');
      if (caps.cookies.status === 'partial') {
        knownLimitations.add(caps.cookies.note);
      }
    } else if (caps.cookies?.status === 'unsupported') {
      unsupportedMechanisms.push('Restricted cookies');
      knownLimitations.add(caps.cookies.note);
    }

    if (caps.localStorage?.status === 'supported') {
      supportedMethods.push('LocalStorage');
    }
    if (caps.sessionStorage?.status === 'partial') {
      supportedMethods.push('SessionStorage (tab-scoped)');
      knownLimitations.add('SessionStorage entries apply only to restored tab instance.');
    }
    if (caps.indexedDb?.status === 'unsupported') {
      unsupportedMechanisms.push('IndexedDB auth store / WebCrypto non-extractable keys');
      knownLimitations.add(caps.indexedDb.note);
    }
    if (caps.csrf?.status === 'not_guaranteed') {
      unsupportedMechanisms.push('CSRF token replay (not guaranteed)');
      knownLimitations.add('CSRF protection detected; tokens may require page reload after restore.');
    }
    if (inspection.tokenAnalysis?.hasRotationRisk) {
      knownLimitations.add(inspection.tokenAnalysis.rotationWarning);
    }
    if (inspection.networkAnalysis?.behavioralSummary?.hasMfaOrCaptchaCue) {
      knownLimitations.add('MFA, OTP, or anti-bot challenge observed; automated replay cannot bypass challenges.');
    }
    knownLimitations.add('Server-side session expiration or token revocation cannot be bypassed.');

    const profile = await this.repository.saveProfile({
      origin,
      domain: extractDomain(origin),
      title: inspection.title || existing?.title || extractDomain(origin),
      favIconUrl: inspection.favIconUrl || existing?.favIconUrl || '',
      authType: inspection.authType,
      detectedMechanisms: inspection.detectedMechanisms,
      confidence: inspection.confidence,
      confidenceScore: inspection.confidenceScore,
      overallAssessment: inspection.overallAssessment || ASSESSMENT_LEVELS.UNKNOWN,
      lifecycleStatus: inspection.lifecycleStatus || PROFILE_STATUSES.DETECTED,
      preservationCapabilities: inspection.preservationCapabilities,
      supportedPreservationMethods: supportedMethods,
      unsupportedMechanisms,
      knownLimitations: Array.from(knownLimitations).filter(Boolean).slice(0, 12),
      cookieSummary: (inspection.cookieAnalysis?.cookies || []).slice(0, 30),
      storageSummary: {
        inspected: Boolean(inspection.storageAnalysis?.inspected),
        localStorageAuthKeys: (inspection.storageAnalysis?.localStorage?.authEntries || []).map((e) => ({
          key: e.key,
          mechanism: e.mechanism,
          confidence: e.confidence,
          structure: e.structure,
        })),
        sessionStorageAuthKeys: (inspection.storageAnalysis?.sessionStorage?.authEntries || []).map((e) => ({
          key: e.key,
          mechanism: e.mechanism,
          confidence: e.confidence,
          structure: e.structure,
        })),
        indexedDbAuthStores: inspection.storageAnalysis?.indexedDb?.authDatabases || [],
      },
      csrfSummary: inspection.csrfAnalysis,
      networkSummary: {
        authHeaderSchemes: inspection.networkAnalysis?.authHeaderSchemes || [],
        unauthorizedCount: inspection.networkAnalysis?.unauthorizedCount || 0,
        forbiddenCount: inspection.networkAnalysis?.forbiddenCount || 0,
        mv3Limitations: inspection.networkAnalysis?.mv3Limitations || [],
      },
      architectureChanged,
      driftNotes,
      autoCaptureApproved: existing?.autoCaptureApproved === true,
      lastInspectedAt: inspection.lastInspectedAt || Date.now(),
      lastAccessedAt: Date.now(),
    });

    return { profile, architectureChanged, driftNotes };
  }

  /**
   * Update compatibility profile after a user-approved session capture.
   */
  async recordCaptureOutcome(origin, sessionSummary) {
    const profile = await this.repository.getProfile(origin);
    if (!profile) return null;

    const expObs = [...(profile.expirationObservations || [])];
    if (sessionSummary.expirationLabel) {
      expObs.unshift({
        ts: Date.now(),
        label: sessionSummary.expirationLabel,
        expiresAt: sessionSummary.expiresAt || null,
      });
    }

    return this.repository.saveProfile({
      ...profile,
      lastCaptureAt: sessionSummary.capturedAt,
      expirationObservations: expObs.slice(0, 8),
      lastCaptureCookieCount: sessionSummary.cookieCount,
      lastCaptureStorageCount: sessionSummary.storageKeyCount,
      lastAccessedAt: Date.now(),
    });
  }

  /**
   * Learn from a session restoration + verification outcome.
   */
  async recordRestorationOutcome(origin, restorationReport) {
    const profile = await this.repository.getProfile(origin);
    if (!profile) return null;

    const limitations = new Set(profile.knownLimitations || []);
    let lifecycleStatus = PROFILE_STATUSES.RESTORATION_ATTEMPTED;

    if (restorationReport.result === 'successfully_restored') {
      lifecycleStatus = PROFILE_STATUSES.RESTORATION_VERIFIED;
    } else if (restorationReport.result === 'session_expired' || restorationReport.result === 'session_revoked') {
      lifecycleStatus = PROFILE_STATUSES.SESSION_EXPIRED_OR_REVOKED;
      if (restorationReport.summary) limitations.add(restorationReport.summary);
    } else if (restorationReport.result === 'restoration_unsupported') {
      lifecycleStatus = PROFILE_STATUSES.PRESERVATION_UNSUPPORTED;
    } else if (restorationReport.result === 'requires_user_intervention') {
      lifecycleStatus = PROFILE_STATUSES.RESTORATION_ATTEMPTED;
      limitations.add('Site requested MFA, CAPTCHA, or manual authentication challenge during restoration.');
    }

    return this.repository.saveProfile({
      ...profile,
      lifecycleStatus,
      lastRestorationAt: Date.now(),
      lastRestorationResult: restorationReport.result,
      lastRestorationResultLabel: restorationReport.resultLabel,
      lastRestorationSummary: restorationReport.summary,
      lastSuccessfulRestorationAt: restorationReport.result === 'successfully_restored'
        ? Date.now()
        : (profile.lastSuccessfulRestorationAt || null),
      knownLimitations: Array.from(limitations).filter(Boolean).slice(0, 12),
      lastAccessedAt: Date.now(),
    });
  }
}

