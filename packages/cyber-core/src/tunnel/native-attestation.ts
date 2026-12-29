import { CoreError, CoreErrorCode, err, ok, type Result } from '../errors.js';

export type NativeProtocolEvidenceType =
  | 'WIREGUARD_NOISE_IK'
  | 'OPENVPN_TLS_SESSION'
  | 'ANDROID_IKEV2_PROFILE_CONNECTED';

export interface NativeAttestationContext {
  readonly backendId: string;
  readonly protocolId: string;
  readonly protocolTransport: string;
  readonly encapsulationId?: string;
  readonly outerTransport?: string;
  readonly sessionId: string;
  readonly sessionEpoch: number;
  readonly networkGeneration: number;
  readonly challengeNonce: string;
  readonly peerFingerprintSha256: string;
  readonly evidenceType: NativeProtocolEvidenceType;
}

export interface NativeAttestationPayload extends NativeAttestationContext {
  readonly schemaVersion: 1;
  readonly observedAtEpochMillis: number;
}

export interface NativeAttestationEvidence {
  readonly keyId: string;
  /** IEEE P1363 fixed-width r||s signature, base64url encoded (64 bytes for P-256). */
  readonly signatureBase64Url: string;
  readonly payload: NativeAttestationPayload;
}

export interface NativeAttestationPolicy {
  /** Maximum permitted age of native handshake/session observation. */
  readonly maxAgeMs: number;
  /** Small allowance for clock skew into the future. */
  readonly maxFutureSkewMs: number;
}

const DOMAIN = new TextEncoder().encode('CYBER-NATIVE-BACKEND-ATTESTATION\0');
const TOKEN_PATTERN = /^[A-Z][A-Z0-9_-]{0,63}$/;
const BACKEND_ID_PATTERN = /^[a-z][a-z0-9-]{1,63}$/;
const SESSION_ID_PATTERN = /^[A-Za-z0-9._:-]{8,128}$/;
const FINGERPRINT_PATTERN = /^[0-9a-f]{64}$/;
const MAX_STRING_BYTES = 1024;
const MAX_CONSUMED_NONCES = 4096;
const MAX_PENDING_NONCES = 4096;

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer;
}

function encodeBase64Url(bytes: Uint8Array): string {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function decodeBase64Url(value: string, expectedLength: number): Uint8Array {
  if (!/^[A-Za-z0-9_-]+$/.test(value)) throw new TypeError('Invalid base64url value.');
  const normalized = value.replace(/-/g, '+').replace(/_/g, '/');
  const padded = normalized + '='.repeat((4 - (normalized.length % 4)) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
  if (bytes.length !== expectedLength) throw new TypeError('Unexpected binary field length.');
  return bytes;
}

function writeUint16(value: number): Uint8Array {
  const bytes = new Uint8Array(2);
  new DataView(bytes.buffer).setUint16(0, value, false);
  return bytes;
}

function writeUint64(value: number): Uint8Array {
  if (!Number.isSafeInteger(value) || value < 0) throw new TypeError('Attestation integer is out of range.');
  const bytes = new Uint8Array(8);
  new DataView(bytes.buffer).setBigUint64(0, BigInt(value), false);
  return bytes;
}

function encodeString(value: string): Uint8Array {
  const bytes = new TextEncoder().encode(value);
  if (bytes.length > MAX_STRING_BYTES) throw new TypeError('Attestation string exceeds the size limit.');
  return concat([writeUint16(bytes.length), bytes]);
}

function concat(parts: readonly Uint8Array[]): Uint8Array {
  const length = parts.reduce((total, part) => total + part.length, 0);
  const output = new Uint8Array(length);
  let offset = 0;
  for (const part of parts) {
    output.set(part, offset);
    offset += part.length;
  }
  return output;
}

function validateContext(context: NativeAttestationContext): void {
  if (!context || typeof context !== 'object') throw new TypeError('Attestation context is required.');
  if (!BACKEND_ID_PATTERN.test(context.backendId)) throw new TypeError('Invalid backend ID.');
  if (!TOKEN_PATTERN.test(context.protocolId) || !TOKEN_PATTERN.test(context.protocolTransport)) {
    throw new TypeError('Invalid protocol or transport ID.');
  }
  if (context.encapsulationId !== undefined && !TOKEN_PATTERN.test(context.encapsulationId)) {
    throw new TypeError('Invalid encapsulation ID.');
  }
  if (context.outerTransport !== undefined && !TOKEN_PATTERN.test(context.outerTransport)) {
    throw new TypeError('Invalid outer transport ID.');
  }
  if (typeof context.sessionId !== 'string' || !SESSION_ID_PATTERN.test(context.sessionId)) {
    throw new TypeError('Invalid native session ID.');
  }
  if (!Number.isSafeInteger(context.sessionEpoch) || context.sessionEpoch < 0 ||
      !Number.isSafeInteger(context.networkGeneration) || context.networkGeneration < 0) {
    throw new TypeError('Invalid session or network generation.');
  }
  decodeBase64Url(context.challengeNonce, 32);
  if (!FINGERPRINT_PATTERN.test(context.peerFingerprintSha256)) {
    throw new TypeError('Invalid peer fingerprint.');
  }
  const evidenceByProtocol: Readonly<Record<string, NativeProtocolEvidenceType>> = {
    WIREGUARD: 'WIREGUARD_NOISE_IK',
    OPENVPN: 'OPENVPN_TLS_SESSION',
    IKEV2_IPSEC: 'ANDROID_IKEV2_PROFILE_CONNECTED',
  };
  const expectedEvidenceType = evidenceByProtocol[context.protocolId];
  if (!expectedEvidenceType || context.evidenceType !== expectedEvidenceType) {
    throw new TypeError('Native evidence type does not match the selected protocol.');
  }
}

/**
 * Deterministic binary encoding shared by the TypeScript verifier and native
 * Android signer. Android must emit a 64-byte P1363 signature for P-256.
 *
 * Field order: domain, schemaVersion, backendId, protocolId, protocolTransport,
 * encapsulationId, outerTransport, sessionId, sessionEpoch, networkGeneration,
 * 32-byte challenge nonce, peer fingerprint, evidence type, observedAtEpochMillis.
 */
export function serializeNativeAttestationPayload(payload: NativeAttestationPayload): Uint8Array {
  validateContext(payload);
  if (payload.schemaVersion !== 1) throw new TypeError('Unsupported attestation schema version.');
  if (!Number.isSafeInteger(payload.observedAtEpochMillis) || payload.observedAtEpochMillis <= 0) {
    throw new TypeError('Invalid attestation observation time.');
  }

  return concat([
    DOMAIN,
    writeUint16(payload.schemaVersion),
    encodeString(payload.backendId),
    encodeString(payload.protocolId),
    encodeString(payload.protocolTransport),
    encodeString(payload.encapsulationId ?? ''),
    encodeString(payload.outerTransport ?? ''),
    encodeString(payload.sessionId),
    writeUint64(payload.sessionEpoch),
    writeUint64(payload.networkGeneration),
    decodeBase64Url(payload.challengeNonce, 32),
    encodeString(payload.peerFingerprintSha256),
    encodeString(payload.evidenceType),
    writeUint64(payload.observedAtEpochMillis),
  ]);
}

export function createNativeAttestationNonce(): string {
  if (!globalThis.crypto?.getRandomValues) {
    throw new CoreError(CoreErrorCode.CRYPTO_UNAVAILABLE, 'Secure random generation is unavailable.');
  }
  const nonce = new Uint8Array(32);
  globalThis.crypto.getRandomValues(nonce);
  return encodeBase64Url(nonce);
}

/** Creates an opaque per-connection identifier from 256 bits of secure randomness. */
export function createNativeAttestationSessionId(): string {
  return createNativeAttestationNonce();
}

export class P256NativeAttestationVerifier {
  private constructor(
    private readonly publicKey: CryptoKey,
    readonly keyId: string,
    private readonly policy: NativeAttestationPolicy
  ) {}

  private readonly consumedNonces = new Map<string, number>();
  private readonly pendingNonces = new Set<string>();

  private pruneConsumedNonces(nowEpochMillis: number): void {
    const cutoff = nowEpochMillis - this.policy.maxAgeMs - this.policy.maxFutureSkewMs;
    for (const [nonce, consumedAt] of this.consumedNonces) {
      if (consumedAt < cutoff) this.consumedNonces.delete(nonce);
    }
  }

  static async fromSpki(
    publicKeySpki: Uint8Array,
    policy: NativeAttestationPolicy
  ): Promise<P256NativeAttestationVerifier> {
    if (!globalThis.crypto?.subtle) {
      throw new CoreError(CoreErrorCode.CRYPTO_UNAVAILABLE, 'WebCrypto is unavailable for native attestation.');
    }
    if (!policy || typeof policy !== 'object' ||
        !Number.isSafeInteger(policy.maxAgeMs) || policy.maxAgeMs <= 0 ||
        !Number.isSafeInteger(policy.maxFutureSkewMs) || policy.maxFutureSkewMs < 0 ||
        policy.maxAgeMs > Number.MAX_SAFE_INTEGER - policy.maxFutureSkewMs) {
      throw new CoreError(CoreErrorCode.INVALID_CONFIG, 'Native attestation freshness policy is invalid.');
    }
    if (!(publicKeySpki instanceof Uint8Array) || publicKeySpki.length === 0 || publicKeySpki.length > 1024) {
      throw new CoreError(CoreErrorCode.INVALID_KEY, 'Native attestation public key is invalid.');
    }

    try {
      const keyBytes = publicKeySpki.slice();
      const publicKey = await globalThis.crypto.subtle.importKey(
        'spki',
        toArrayBuffer(keyBytes),
        { name: 'ECDSA', namedCurve: 'P-256' },
        false,
        ['verify']
      );
      const digest = new Uint8Array(await globalThis.crypto.subtle.digest('SHA-256', toArrayBuffer(keyBytes)));
      const keyId = Array.from(digest, (byte) => byte.toString(16).padStart(2, '0')).join('');
      return new P256NativeAttestationVerifier(publicKey, keyId, Object.freeze({ ...policy }));
    } catch {
      throw new CoreError(CoreErrorCode.INVALID_KEY, 'Native attestation public key could not be imported.');
    }
  }

  async verify(
    evidence: NativeAttestationEvidence,
    expected: NativeAttestationContext,
    nowEpochMillis: number
  ): Promise<Result<void>> {
    try {
      validateContext(expected);
      if (!Number.isSafeInteger(nowEpochMillis) || nowEpochMillis <= 0) {
        return err(new CoreError(CoreErrorCode.HANDSHAKE_UNVERIFIED, 'Native attestation verification failed.'));
      }
      if (!evidence || evidence.keyId !== this.keyId) {
        return err(new CoreError(CoreErrorCode.HANDSHAKE_UNVERIFIED, 'Native attestation verification failed.'));
      }

      const payload = evidence.payload;
      validateContext(payload);
      if (payload.schemaVersion !== 1 ||
          payload.backendId !== expected.backendId ||
          payload.protocolId !== expected.protocolId ||
          payload.protocolTransport !== expected.protocolTransport ||
          (payload.encapsulationId ?? undefined) !== expected.encapsulationId ||
          (payload.outerTransport ?? undefined) !== expected.outerTransport ||
          payload.sessionId !== expected.sessionId ||
          payload.sessionEpoch !== expected.sessionEpoch ||
          payload.networkGeneration !== expected.networkGeneration ||
          payload.challengeNonce !== expected.challengeNonce ||
          payload.peerFingerprintSha256 !== expected.peerFingerprintSha256 ||
          payload.evidenceType !== expected.evidenceType) {
        return err(new CoreError(CoreErrorCode.HANDSHAKE_UNVERIFIED, 'Native attestation verification failed.'));
      }

      if (!Number.isSafeInteger(payload.observedAtEpochMillis) || payload.observedAtEpochMillis <= 0 ||
          payload.observedAtEpochMillis > nowEpochMillis + this.policy.maxFutureSkewMs ||
          nowEpochMillis - payload.observedAtEpochMillis > this.policy.maxAgeMs) {
        return err(new CoreError(CoreErrorCode.HANDSHAKE_UNVERIFIED, 'Native attestation verification failed.'));
      }

      this.pruneConsumedNonces(nowEpochMillis);
      const nonce = payload.challengeNonce;
      if (this.consumedNonces.has(nonce) || this.pendingNonces.has(nonce) ||
          this.pendingNonces.size >= MAX_PENDING_NONCES) {
        return err(new CoreError(CoreErrorCode.HANDSHAKE_UNVERIFIED, 'Native attestation verification failed.'));
      }

      this.pendingNonces.add(nonce);
      try {
        const signature = decodeBase64Url(evidence.signatureBase64Url, 64);
        const serialized = serializeNativeAttestationPayload(payload);
        const valid = await globalThis.crypto.subtle.verify(
          { name: 'ECDSA', hash: 'SHA-256' },
          this.publicKey,
          toArrayBuffer(signature),
          toArrayBuffer(serialized)
        );
        if (!valid) {
          return err(new CoreError(CoreErrorCode.HANDSHAKE_UNVERIFIED, 'Native attestation verification failed.'));
        }
        if (this.consumedNonces.size >= MAX_CONSUMED_NONCES) {
          this.pruneConsumedNonces(nowEpochMillis);
          if (this.consumedNonces.size >= MAX_CONSUMED_NONCES) {
            return err(new CoreError(CoreErrorCode.HANDSHAKE_UNVERIFIED, 'Native attestation verification failed.'));
          }
        }
        this.consumedNonces.set(nonce, nowEpochMillis);
        return ok(undefined);
      } finally {
        this.pendingNonces.delete(nonce);
      }
    } catch {
      return err(new CoreError(CoreErrorCode.HANDSHAKE_UNVERIFIED, 'Native attestation verification failed.'));
    }
  }
}
