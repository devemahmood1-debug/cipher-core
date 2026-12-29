/**
 * CIPHER-CORE — Cryptographic Boundary Helpers (Standard WebCrypto Only)
 *
 * Security rules:
 * - ZERO custom cryptographic algorithms.
 * - Clearly distinguishes:
 *     1. Hashing (SHA-256) — detects accidental corruption, NOT authenticity.
 *     2. Digital Signatures (Ed25519 via WebCrypto) — authenticates origin
 *        against an explicit, trusted public signing key.
 * - Never invents a hardcoded trust root.
 * - Fails closed with CRYPTO_UNAVAILABLE if the runtime lacks required primitives.
 */

import { CoreError, CoreErrorCode, Result, err, ok } from '../errors.js';

export function canonicalizeJson(value: unknown): string {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((v) => canonicalizeJson(v)).join(',')}]`;
  }
  const entries = Object.entries(value as Record<string, unknown>)
    .filter(([, v]) => v !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${canonicalizeJson(v)}`).join(',')}}`;
}

function getSubtleCrypto(): SubtleCrypto | null {
  const api = globalThis.crypto?.subtle;
  return api ?? null;
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

function bytesToBase64Raw(bytes: Uint8Array): string {
  let bin = '';
  for (let i = 0; i < bytes.length; i += 1) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin);
}

function base64ToBytesRaw(b64: string): Result<Uint8Array<ArrayBuffer>> {
  if (typeof b64 !== 'string' || b64.length === 0 || /\s/.test(b64)) {
    return err(new CoreError(CoreErrorCode.INVALID_KEY, 'Invalid base64 encoding.'));
  }
  try {
    const bin = atob(b64);
    const out = new Uint8Array(new ArrayBuffer(bin.length));
    for (let i = 0; i < bin.length; i += 1) {
      out[i] = bin.charCodeAt(i);
    }
    return ok(out);
  } catch {
    return err(new CoreError(CoreErrorCode.INVALID_KEY, 'Malformed base64 string.'));
  }
}

/**
 * Computes a standard SHA-256 hex digest using WebCrypto.
 * NOTE: A SHA-256 hash alone detects accidental corruption, NOT malicious
 * forgery unless authenticated by a trusted digital signature.
 */
export async function sha256Hex(canonicalInput: string): Promise<Result<string>> {
  const subtle = getSubtleCrypto();
  if (!subtle) {
    return err(
      new CoreError(
        CoreErrorCode.CRYPTO_UNAVAILABLE,
        'WebCrypto subtle.digest is unavailable in this runtime.'
      )
    );
  }
  try {
    const encoded = new TextEncoder().encode(canonicalInput);
    const digest = await subtle.digest('SHA-256', encoded);
    return ok(bytesToHex(new Uint8Array(digest)));
  } catch {
    return err(new CoreError(CoreErrorCode.CRYPTO_UNAVAILABLE, 'SHA-256 digest failed.'));
  }
}

/**
 * Generates an ephemeral Ed25519 key pair strictly for local offline signing
 * and verification tests via standard WebCrypto.
 */
export async function generateEd25519TestKeyPair(): Promise<
  Result<{ publicKeySpkiBase64: string; privateKey: CryptoKey }>
> {
  const subtle = getSubtleCrypto();
  if (!subtle) {
    return err(new CoreError(CoreErrorCode.CRYPTO_UNAVAILABLE, 'WebCrypto unavailable.'));
  }
  try {
    const keyPair = (await subtle.generateKey(
      { name: 'Ed25519' },
      false, // non-extractable private key!
      ['sign', 'verify']
    )) as CryptoKeyPair;
    const spki = await subtle.exportKey('spki', keyPair.publicKey);
    return ok({
      publicKeySpkiBase64: bytesToBase64Raw(new Uint8Array(spki)),
      privateKey: keyPair.privateKey,
    });
  } catch {
    return err(
      new CoreError(
        CoreErrorCode.CRYPTO_UNAVAILABLE,
        'Ed25519 is not supported by this runtime WebCrypto implementation.'
      )
    );
  }
}

export async function signEd25519Payload(
  canonicalPayload: string,
  privateKey: CryptoKey
): Promise<Result<string>> {
  const subtle = getSubtleCrypto();
  if (!subtle) {
    return err(new CoreError(CoreErrorCode.CRYPTO_UNAVAILABLE, 'WebCrypto unavailable.'));
  }
  try {
    const data = new TextEncoder().encode(canonicalPayload);
    const sig = await subtle.sign({ name: 'Ed25519' }, privateKey, data);
    return ok(bytesToBase64Raw(new Uint8Array(sig)));
  } catch {
    return err(new CoreError(CoreErrorCode.SIGNATURE_INVALID, 'Ed25519 signing failed.'));
  }
}

export async function verifyEd25519Signature(
  canonicalPayload: string,
  signatureBase64: string,
  publicKeySpkiBase64: string
): Promise<Result<boolean>> {
  const subtle = getSubtleCrypto();
  if (!subtle) {
    return err(
      new CoreError(
        CoreErrorCode.CRYPTO_UNAVAILABLE,
        'WebCrypto Ed25519 verification unavailable; failing closed.'
      )
    );
  }

  const sigBytes = base64ToBytesRaw(signatureBase64);
  if (!sigBytes.ok) return sigBytes;
  if (sigBytes.value.length !== 64) {
    return err(
      new CoreError(CoreErrorCode.SIGNATURE_INVALID, 'Ed25519 signature must be exactly 64 bytes.')
    );
  }

  const pubBytes = base64ToBytesRaw(publicKeySpkiBase64);
  if (!pubBytes.ok) return pubBytes;

  try {
    const key = await subtle.importKey(
      'spki',
      pubBytes.value,
      { name: 'Ed25519' },
      false,
      ['verify']
    );
    const data = new TextEncoder().encode(canonicalPayload);
    const valid = await subtle.verify({ name: 'Ed25519' }, key, sigBytes.value, data);
    return ok(valid);
  } catch {
    return err(
      new CoreError(
        CoreErrorCode.SIGNATURE_INVALID,
        'Invalid Ed25519 public key or signature verification failure.'
      )
    );
  }
}
