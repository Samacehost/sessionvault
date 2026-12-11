/**
 * Confidence Scoring & Authentication Profiling Engine
 * Synthesizes multi-layer evidence into preservation assessments and 7-state lifecycle status.
 */

import { ASSESSMENT_LEVELS, PROFILE_STATUSES } from '../shared/constants.js';

/**
 * Compute overall detection confidence, preservation capability matrix, and assessment.
 *
 * @param {object} inputs
 * @param {object} inputs.cookieAnalysis
 * @param {object} inputs.storageAnalysis
 * @param {object} inputs.tokenAnalysis
 * @param {object} inputs.csrfAnalysis
 * @param {object} inputs.networkAnalysis
 * @param {object|null} inputs.existingProfile
 * @returns {object}
 */
export function computeConfidenceProfile({
  cookieAnalysis,
  storageAnalysis,
  tokenAnalysis,
  csrfAnalysis,
  networkAnalysis,
  existingProfile = null,
}) {
  const mechanismSet = new Set([
    ...(cookieAnalysis?.detectedMechanisms || []),
    ...(storageAnalysis?.detectedMechanisms || []),
    ...(tokenAnalysis?.detectedMechanisms || []),
    ...(csrfAnalysis?.detectedMechanisms || []),
    ...(networkAnalysis?.detectedMechanisms || []),
  ]);

  const detectedMechanisms = Array.from(mechanismSet);

  // Calculate evidence confidence (0 - 100)
  let score = 0;

  if (cookieAnalysis?.authCookieCount > 0) {
    const topCookieScore = Math.max(...cookieAnalysis.cookies.filter((c) => c.isLikelyAuth).map((c) => c.score), 0);
    score += Math.round(topCookieScore * 0.65);
    if (cookieAnalysis.hasHttpOnlyAuth) score += 12;
  } else if (cookieAnalysis?.candidateCookieCount > 0) {
    score += 20;
  }

  const lsAuthCount = storageAnalysis?.localStorage?.authEntries?.length || 0;
  const ssAuthCount = storageAnalysis?.sessionStorage?.authEntries?.length || 0;
  const idbAuthCount = storageAnalysis?.indexedDb?.authDatabases?.length || 0;

  if (lsAuthCount > 0) score += 25;
  if (ssAuthCount > 0) score += 15;
  if (idbAuthCount > 0) score += 15;

  if (csrfAnalysis?.present) score += 8;
  if (networkAnalysis?.behavioralSummary?.hasAuthenticatedUiCues) score += 15;
  if (networkAnalysis?.behavioralSummary?.hasLogoutControl) score += 12;
  if ((networkAnalysis?.authHeaderSchemes?.length || 0) > 0) score += 15;
  if (networkAnalysis?.behavioralSummary?.dashboardRedirectSeen) score += 10;

  // Conflicting signals when unauthenticated login prompt is visible with no auth artifacts
  if (
    networkAnalysis?.behavioralSummary?.hasLoginForm &&
    cookieAnalysis?.authCookieCount === 0 &&
    lsAuthCount === 0 &&
    ssAuthCount === 0
  ) {
    score = Math.min(score, 30);
  }

  score = Math.max(0, Math.min(100, score));

  let confidence = 'None';
  if (score >= 70) confidence = 'High';
  else if (score >= 42) confidence = 'Medium';
  else if (score > 0) confidence = 'Low';

  // Build honest Preservation Capabilities breakdown
  const cookiesRestorableCount = (cookieAnalysis?.cookies || []).filter(
    (c) => (c.isLikelyAuth || c.category === 'candidate_auth') && c.restorationCompatibility?.supported
  ).length;
  const cookiesBlockedCount = (cookieAnalysis?.cookies || []).filter(
    (c) => (c.isLikelyAuth || c.category === 'candidate_auth') && !c.restorationCompatibility?.supported
  ).length;

  let cookiePreservation;
  if (cookiesRestorableCount > 0 && cookiesBlockedCount === 0) {
    cookiePreservation = {
      status: 'supported',
      label: 'Supported',
      note: `${cookiesRestorableCount} likely auth cookie(s) compatible with Chrome Cookies API preservation.`,
    };
  } else if (cookiesRestorableCount > 0 && cookiesBlockedCount > 0) {
    cookiePreservation = {
      status: 'partial',
      label: 'Partially supported',
      note: `${cookiesRestorableCount} restorable, ${cookiesBlockedCount} restricted by attribute/scheme/expiry rules.`,
    };
  } else if (cookiesBlockedCount > 0) {
    cookiePreservation = {
      status: 'unsupported',
      label: 'Unsupported',
      note: 'Detected auth cookies cannot be restored safely under current origin constraints.',
    };
  } else {
    cookiePreservation = {
      status: 'none_detected',
      label: 'None detected',
      note: 'No strong authentication cookies identified.',
    };
  }

  let localStoragePreservation;
  if (!storageAnalysis?.inspected) {
    localStoragePreservation = {
      status: 'unknown',
      label: 'Not inspected (open tab required)',
      note: 'Inspect while an active tab on this origin is open to inspect DOM LocalStorage.',
    };
  } else if (lsAuthCount > 0) {
    localStoragePreservation = {
      status: 'supported',
      label: 'Supported (subject to origin & server policy)',
      note: `${lsAuthCount} LocalStorage auth entry/entries found. May still invalidate if tokens are device-bound or rotated.`,
    };
  } else {
    localStoragePreservation = {
      status: 'none_detected',
      label: 'None detected',
      note: 'No authentication entries detected in LocalStorage.',
    };
  }

  let sessionStoragePreservation;
  if (!storageAnalysis?.inspected) {
    sessionStoragePreservation = {
      status: 'unknown',
      label: 'Not inspected',
      note: 'Requires open tab on this origin.',
    };
  } else if (ssAuthCount > 0) {
    sessionStoragePreservation = {
      status: 'partial',
      label: 'Supported within restored tab only',
      note: `${ssAuthCount} SessionStorage entry/entries detected. Tab-isolated by browser design.`,
    };
  } else {
    sessionStoragePreservation = {
      status: 'none_detected',
      label: 'None detected',
      note: 'No authentication entries detected in SessionStorage.',
    };
  }

  const indexedDbPreservation = idbAuthCount > 0
    ? {
        status: 'unsupported',
        label: 'Unsupported (inspection only)',
        note: 'IndexedDB auth database detected. Complex objects or non-extractable WebCrypto keys cannot be safely replayed.',
      }
    : {
        status: 'none_detected',
        label: 'None detected',
        note: 'No authentication IndexedDB databases detected.',
      };

  const csrfPreservation = csrfAnalysis?.present
    ? {
        status: 'not_guaranteed',
        label: 'Not guaranteed',
        note: csrfAnalysis.advisory,
      }
    : {
        status: 'none_detected',
        label: 'Not detected',
        note: csrfAnalysis?.advisory || 'No CSRF tokens observed.',
      };

  const serverSessionValidity = {
    status: 'cannot_be_guaranteed',
    label: 'Cannot be guaranteed',
    note: tokenAnalysis?.rotationWarning || 'Server-side session revocation, IP/device checks, or inactivity timeouts cannot be overridden by local replay.',
  };

  // Overall assessment + initial profile status
  const hasAnySupportedChannel =
    cookiePreservation.status === 'supported' ||
    cookiePreservation.status === 'partial' ||
    localStoragePreservation.status === 'supported';

  const hasUnsupportedLimitation =
    indexedDbPreservation.status === 'unsupported' ||
    Boolean(tokenAnalysis?.hasRotationRisk) ||
    Boolean(csrfAnalysis?.present) ||
    Boolean(networkAnalysis?.behavioralSummary?.hasMfaOrCaptchaCue) ||
    cookiePreservation.status === 'partial';

  let overallAssessment = ASSESSMENT_LEVELS.UNKNOWN;
  let suggestedLifecycle = PROFILE_STATUSES.DETECTED;

  if (detectedMechanisms.length === 0 && !networkAnalysis?.behavioralSummary?.hasLoginForm) {
    overallAssessment = ASSESSMENT_LEVELS.UNKNOWN;
    suggestedLifecycle = PROFILE_STATUSES.UNKNOWN;
  } else if (!hasAnySupportedChannel && (idbAuthCount > 0 || networkAnalysis?.behavioralSummary?.hasMfaOrCaptchaCue || cookiesBlockedCount > 0)) {
    overallAssessment = ASSESSMENT_LEVELS.UNSUPPORTED;
    suggestedLifecycle = PROFILE_STATUSES.PRESERVATION_UNSUPPORTED;
  } else if (hasAnySupportedChannel && hasUnsupportedLimitation) {
    overallAssessment = ASSESSMENT_LEVELS.PARTIALLY_RESTORABLE;
    suggestedLifecycle = PROFILE_STATUSES.PRESERVATION_SUPPORTED;
  } else if (hasAnySupportedChannel) {
    overallAssessment = ASSESSMENT_LEVELS.RESTORABLE;
    suggestedLifecycle = PROFILE_STATUSES.PRESERVATION_SUPPORTED;
  } else if (networkAnalysis?.behavioralSummary?.hasLoginForm) {
    overallAssessment = ASSESSMENT_LEVELS.LIMITED;
    suggestedLifecycle = PROFILE_STATUSES.DETECTED;
  }

  // Preserve verified / expired states if existing profile already confirmed outcome, unless new fresh evidence indicates active detection change
  let lifecycleStatus = suggestedLifecycle;
  if (
    existingProfile?.lifecycleStatus === PROFILE_STATUSES.RESTORATION_VERIFIED ||
    existingProfile?.lifecycleStatus === PROFILE_STATUSES.RESTORATION_ATTEMPTED ||
    existingProfile?.lifecycleStatus === PROFILE_STATUSES.SESSION_EXPIRED_OR_REVOKED
  ) {
    // Keep prior verification state until a new capture/restore overrides it,
    // UNLESS page inspection shows a newly signed-in login state vs expired state.
    if (networkAnalysis?.behavioralSummary?.hasLoginForm && cookieAnalysis?.authCookieCount === 0) {
      lifecycleStatus = PROFILE_STATUSES.SESSION_EXPIRED_OR_REVOKED;
    } else if (existingProfile.lifecycleStatus) {
      lifecycleStatus = existingProfile.lifecycleStatus;
    }
  }

  return {
    score,
    confidence,
    detectedMechanisms,
    overallAssessment,
    lifecycleStatus,
    preservationCapabilities: {
      cookies: cookiePreservation,
      localStorage: localStoragePreservation,
      sessionStorage: sessionStoragePreservation,
      indexedDb: indexedDbPreservation,
      csrf: csrfPreservation,
      serverSessionValidity,
    },
  };
}

