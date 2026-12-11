/**
 * Token-Based Authentication Analyzer
 * Synthesizes token evidence (JWT, Bearer, OAuth/OIDC, Refresh tokens, custom API tokens)
 * across cookies, browser storage, and MV3 network observations without logging token secrets.
 */

export function analyzeTokens(cookieAnalysis, storageAnalysis, networkAnalysis) {
  const tokens = [];
  const mechanisms = new Set();
  let hasRotationRisk = false;
  let hasExpiredJwt = false;

  // 1. Cookie-carried tokens
  for (const c of cookieAnalysis?.cookies || []) {
    if (c.metadata?.jwtSummary) {
      mechanisms.add('JWT cookie token');
      if (c.metadata.jwtSummary.isExpired) hasExpiredJwt = true;
      tokens.push({
        source: 'cookie',
        identifier: c.name,
        tokenType: 'JWT',
        alg: c.metadata.jwtSummary.alg,
        hasExpiration: c.metadata.jwtSummary.hasExpiration,
        isExpired: c.metadata.jwtSummary.isExpired,
        ttlSeconds: c.metadata.jwtSummary.ttlSeconds,
        claimKeys: c.metadata.jwtSummary.claimKeys,
        rotationRisk: c.category === 'refresh_token',
      });
    } else if (c.category === 'refresh_token') {
      mechanisms.add('Refresh token cookie');
      hasRotationRisk = true;
      tokens.push({
        source: 'cookie',
        identifier: c.name,
        tokenType: 'Refresh Token (opaque/signed)',
        hasExpiration: !c.metadata.sessionBased,
        isExpired: c.metadata.ttlSeconds === 0 && !c.metadata.sessionBased,
        ttlSeconds: c.metadata.ttlSeconds,
        rotationRisk: true,
      });
    } else if (c.category === 'jwt_or_token_cookie') {
      mechanisms.add('Token cookie');
      tokens.push({
        source: 'cookie',
        identifier: c.name,
        tokenType: 'API/Auth Token Cookie',
        hasExpiration: !c.metadata.sessionBased,
        isExpired: c.metadata.ttlSeconds === 0 && !c.metadata.sessionBased,
        ttlSeconds: c.metadata.ttlSeconds,
        rotationRisk: false,
      });
    }
  }

  // 2. Storage-carried tokens
  const allStorageEntries = [
    ...(storageAnalysis?.localStorage?.authEntries || []),
    ...(storageAnalysis?.sessionStorage?.authEntries || []),
  ];

  for (const entry of allStorageEntries) {
    const jwt = entry.structure?.jwtSummary;
    if (jwt) {
      mechanisms.add('JWT browser storage token');
      if (jwt.isExpired) hasExpiredJwt = true;
    }
    if (entry.rotationRisk) {
      hasRotationRisk = true;
      mechanisms.add('OAuth / Refresh token state');
    } else if (!jwt) {
      mechanisms.add('Browser storage API token');
    }

    tokens.push({
      source: entry.area,
      identifier: entry.key,
      tokenType: jwt ? 'JWT' : entry.mechanism,
      alg: jwt?.alg || null,
      hasExpiration: jwt ? jwt.hasExpiration : false,
      isExpired: jwt ? jwt.isExpired : false,
      ttlSeconds: jwt ? jwt.ttlSeconds : null,
      claimKeys: jwt?.claimKeys || entry.structure?.nestedAuthKeys || [],
      rotationRisk: entry.rotationRisk,
    });
  }

  // 3. Network Authorization header schemes (scheme-only, never header value)
  for (const scheme of networkAnalysis?.authHeaderSchemes || []) {
    if (scheme === 'Bearer') {
      mechanisms.add('Bearer Authorization header');
      tokens.push({
        source: 'network_header',
        identifier: 'Authorization: Bearer',
        tokenType: 'Bearer Token',
        rotationRisk: false,
      });
    } else {
      mechanisms.add(`HTTP ${scheme} Authentication`);
      tokens.push({
        source: 'network_header',
        identifier: `Authorization: ${scheme}`,
        tokenType: `${scheme} Scheme`,
        rotationRisk: false,
      });
    }
  }

  if ((networkAnalysis?.refreshEndpointHits || 0) > 0) {
    hasRotationRisk = true;
    mechanisms.add('Token refresh endpoint activity');
  }

  return {
    tokenCount: tokens.length,
    hasJwt: tokens.some((t) => t.tokenType === 'JWT'),
    hasExpiredJwt,
    hasBearerAuth: (networkAnalysis?.authHeaderSchemes || []).includes('Bearer'),
    hasRotationRisk,
    rotationWarning: hasRotationRisk
      ? 'OAuth/refresh token rotation detected. Server-side token families or device checks may revoke replayed tokens.'
      : null,
    detectedMechanisms: Array.from(mechanisms),
    tokens,
  };
}

