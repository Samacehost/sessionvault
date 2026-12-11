/**
 * Web Crypto API Cryptographic Primitive Service
 * PBKDF2-HMAC-SHA256 key derivation + AES-256-GCM authenticated encryption with AAD binding.
 */

import { CRYPTO_DEFAULTS } from '../shared/constants.js';

const encoder = new TextEncoder();
const decoder = new TextDecoder();

/**
 * Convert Uint8Array to Base64 string safely across arbitrary buffer lengths.
 *
 * @param {Uint8Array} bytes
 * @returns {string}
 */
export function bytesToBase64(bytes) {
  let binary = '';
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
  }
  return btoa(binary);
}

/**
 * Convert Base64 string back into Uint8Array.
 *
 * @param {string} base64
 * @returns {Uint8Array}
 */
export function base64ToBytes(base64) {
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

/**
 * Generate cryptographically secure random bytes.
 *
 * @param {number} length
 * @returns {Uint8Array}
 */
export function randomBytes(length) {
  const buf = new Uint8Array(length);
  crypto.getRandomValues(buf);
  return buf;
}

/**
 * Evaluate passphrase strength locally without storing or transmitting it.
 *
 * @param {string} passphrase
 * @returns {{ score: number, label: string, valid: boolean, issues: string[] }}
 */
export function evaluatePassphraseStrength(passphrase) {
  const issues = [];
  if (!passphrase || typeof passphrase !== 'string') {
    return { score: 0, label: 'Empty', valid: false, issues: ['Enter a passphrase.'] };
  }

  if (passphrase.length < 10) {
    issues.push('Use at least 10 characters.');
  }

  let classes = 0;
  if (/[a-z]/.test(passphrase)) classes++;
  if (/[A-Z]/.test(passphrase)) classes++;
  if (/\d/.test(passphrase)) classes++;
  if (/[^a-zA-Z0-9]/.test(passphrase)) classes++;

  if (classes < 2 && passphrase.length < 14) {
    issues.push('Combine upper/lowercase letters, digits, or symbols.');
  }

  let score = 0;
  if (passphrase.length >= 10) score += 35;
  if (passphrase.length >= 14) score += 20;
  if (passphrase.length >= 20) score += 15;
  score += classes * 7.5;
  score = Math.min(100, Math.round(score));

  let label = 'Weak';
  if (score >= 80) label = 'Strong';
  else if (score >= 60) label = 'Good';
  else if (score >= 40) label = 'Fair';

  return {
    score,
    label,
    valid: passphrase.length >= 10 && issues.length === 0,
    issues,
  };
}

/**
 * Derive an AES-256-GCM key-wrapping key (KEK) from a user passphrase via PBKDF2.
 *
 * @param {string} passphrase
 * @param {Uint8Array} saltBytes
 * @param {number} [iterations]
 * @returns {Promise<CryptoKey>}
 */
export async function deriveKeyFromPassphrase(
  passphrase,
  saltBytes,
  iterations = CRYPTO_DEFAULTS.PBKDF2_ITERATIONS
) {
  if (!passphrase || typeof passphrase !== 'string') {
    throw new Error('Passphrase is required for key derivation.');
  }

  const baseKey = await crypto.subtle.importKey(
    'raw',
    encoder.encode(passphrase),
    'PBKDF2',
    false,
    ['deriveKey']
  );

  return crypto.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt: saltBytes,
      iterations,
      hash: CRYPTO_DEFAULTS.PBKDF2_HASH,
    },
    baseKey,
    {
      name: 'AES-GCM',
      length: CRYPTO_DEFAULTS.KEY_LENGTH,
    },
    false,
    ['encrypt', 'decrypt', 'wrapKey', 'unwrapKey']
  );
}

/**
 * Generate a fresh random 256-bit Data Encryption Key (DEK).
 *
 * @param {boolean} [extractable=true] Required only to wrap or hold ephemeral session key.
 * @returns {Promise<CryptoKey>}
 */
export async function generateDataEncryptionKey(extractable = true) {
  return crypto.subtle.generateKey(
    {
      name: 'AES-GCM',
      length: CRYPTO_DEFAULTS.KEY_LENGTH,
    },
    extractable,
    ['encrypt', 'decrypt']
  );
}

/**
 * Wrap a DEK with a derived KEK using AES-GCM.
 *
 * @param {CryptoKey} dek
 * @param {CryptoKey} kek
 * @returns {Promise<{ iv: string, wrappedKey: string }>}
 */
export async function wrapDataEncryptionKey(dek, kek) {
  const iv = randomBytes(CRYPTO_DEFAULTS.IV_BYTES);
  const wrappedBuffer = await crypto.subtle.wrapKey(
    'raw',
    dek,
    kek,
    {
      name: 'AES-GCM',
      iv,
      additionalData: encoder.encode('SessionVault:DEK:v1'),
    }
  );

  return {
    iv: bytesToBase64(iv),
    wrappedKey: bytesToBase64(new Uint8Array(wrappedBuffer)),
  };
}

/**
 * Unwrap a DEK using a derived KEK.
 *
 * @param {{ iv: string, wrappedKey: string }} wrapped
 * @param {CryptoKey} kek
 * @param {boolean} [extractable=true]
 * @returns {Promise<CryptoKey>}
 */
export async function unwrapDataEncryptionKey(wrapped, kek, extractable = true) {
  const iv = base64ToBytes(wrapped.iv);
  const wrappedBytes = base64ToBytes(wrapped.wrappedKey);

  return crypto.subtle.unwrapKey(
    'raw',
    wrappedBytes,
    kek,
    {
      name: 'AES-GCM',
      iv,
      additionalData: encoder.encode('SessionVault:DEK:v1'),
    },
    {
      name: 'AES-GCM',
      length: CRYPTO_DEFAULTS.KEY_LENGTH,
    },
    extractable,
    ['encrypt', 'decrypt']
  );
}

/**
 * Encrypt arbitrary JSON-serializable data using AES-256-GCM with optional AAD context binding.
 *
 * @param {CryptoKey} key
 * @param {unknown} payload
 * @param {string} [aadContext='SessionVault:Data:v1']
 * @returns {Promise<{ v: number, alg: string, aad: string, iv: string, ciphertext: string }>}
 */
export async function encryptJson(key, payload, aadContext = 'SessionVault:Data:v1') {
  const iv = randomBytes(CRYPTO_DEFAULTS.IV_BYTES);
  const plaintext = encoder.encode(JSON.stringify(payload));
  const aad = encoder.encode(aadContext);

  const cipherBuffer = await crypto.subtle.encrypt(
    {
      name: 'AES-GCM',
      iv,
      additionalData: aad,
    },
    key,
    plaintext
  );

  plaintext.fill(0);

  return {
    v: 1,
    alg: 'AES-256-GCM',
    aad: aadContext,
    iv: bytesToBase64(iv),
    ciphertext: bytesToBase64(new Uint8Array(cipherBuffer)),
  };
}

/**
 * Decrypt an AES-256-GCM envelope and validate AAD context match.
 *
 * @param {CryptoKey} key
 * @param {{ v: number, alg: string, aad?: string, iv: string, ciphertext: string }} envelope
 * @param {string} [expectedAad='SessionVault:Data:v1']
 * @returns {Promise<any>}
 */
export async function decryptJson(key, envelope, expectedAad = 'SessionVault:Data:v1') {
  if (!envelope || envelope.v !== 1 || envelope.alg !== 'AES-256-GCM') {
    throw new Error('Unsupported or corrupted encrypted payload format.');
  }
  if (envelope.aad && envelope.aad !== expectedAad) {
    throw new Error('Encrypted payload context mismatch (cross-origin protection triggered).');
  }

  const iv = base64ToBytes(envelope.iv);
  const cipherBytes = base64ToBytes(envelope.ciphertext);
  const aad = encoder.encode(expectedAad);

  const plainBuffer = await crypto.subtle.decrypt(
    {
      name: 'AES-GCM',
      iv,
      additionalData: aad,
    },
    key,
    cipherBytes
  );

  const plainBytes = new Uint8Array(plainBuffer);
  try {
    return JSON.parse(decoder.decode(plainBytes));
  } finally {
    plainBytes.fill(0);
  }
}

/**
 * Encrypt a portable backup payload with a dedicated user backup passphrase.
 *
 * @param {string} passphrase
 * @param {unknown} payload
 * @returns {Promise<object>}
 */
export async function exportEncryptedPayload(passphrase, payload) {
  const salt = randomBytes(CRYPTO_DEFAULTS.SALT_BYTES);
  const iterations = CRYPTO_DEFAULTS.PBKDF2_ITERATIONS;
  const key = await deriveKeyFromPassphrase(passphrase, salt, iterations);
  const aadContext = 'SessionVaultBackup:v1';
  const envelope = await encryptJson(key, payload, aadContext);

  return {
    format: 'sessionvault-encrypted-backup',
    version: 1,
    exportedAt: Date.now(),
    kdf: {
      algorithm: 'PBKDF2',
      hash: CRYPTO_DEFAULTS.PBKDF2_HASH,
      iterations,
      salt: bytesToBase64(salt),
    },
    envelope,
  };
}

/**
 * Decrypt and verify an encrypted backup file using user backup passphrase.
 *
 * @param {string} passphrase
 * @param {object} bundle
 * @returns {Promise<any>}
 */
export async function importEncryptedPayload(passphrase, bundle) {
  if (!bundle || bundle.format !== 'sessionvault-encrypted-backup' || bundle.version !== 1) {
    throw new Error('Invalid backup format.');
  }
  if (!bundle.kdf?.salt || !bundle.kdf?.iterations || !bundle.envelope) {
    throw new Error('Corrupted backup header metadata.');
  }
  const salt = base64ToBytes(bundle.kdf.salt);
  const key = await deriveKeyFromPassphrase(passphrase, salt, Number(bundle.kdf.iterations));
  return decryptJson(key, bundle.envelope, 'SessionVaultBackup:v1');
}

