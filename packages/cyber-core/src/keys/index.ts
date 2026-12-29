/**
 * CIPHER-CORE — Key Management Engine (Strict Honest Boundaries)
 *
 * Security truths & limitations:
 * 1. JavaScript `Uint8Array` storage is NOT production-grade hardware key
 *    isolation. Garbage collection and JIT optimizations may leave copies in
 *    memory. `fill(0)` is best-effort only.
 * 2. Production WireGuard key generation & Curve25519 public-key derivation
 *    MUST run inside a maintained WireGuard backend (never hand-rolled in JS).
 * 3. This module NEVER generates fake random bytes and claims they are a
 *    valid WireGuard public key. Development slots explicitly mark:
 *      environment: 'DEVELOPMENT_SIMULATED'
 *      publicKeyBase64: null
 *      publicKeyDerivationStatus: 'NOT_IMPLEMENTED_REQUIRES_NATIVE_X25519'
 * 4. Attempting to generate a PRODUCTION key inside this JS runtime fails
 *    closed with CRYPTO_UNAVAILABLE.
 */

import { CoreError, CoreErrorCode, REDACTED, Result, err, ok } from '../errors.js';
import { DiagnosticsEngine } from '../diagnostics/index.js';

export type KeyEnvironment = 'DEVELOPMENT_SIMULATED' | 'PRODUCTION_NATIVE_BOUNDARY';
export type KeyAlgorithm = 'X25519_WIREGUARD';
export type KeyStatus = 'ACTIVE' | 'ROTATED' | 'REVOKED';

export interface KeyHandle {
  readonly keyId: string;
  readonly version: number;
  readonly environment: KeyEnvironment;
  readonly algorithm: KeyAlgorithm;
  readonly publicKeyBase64: string | null;
  readonly publicKeyDerivationStatus: 'NOT_IMPLEMENTED_REQUIRES_NATIVE_X25519' | 'DERIVED_BY_NATIVE_BACKEND';
  readonly createdAtMs: number;
  readonly status: KeyStatus;
  readonly zeroizationGuarantee: 'BEST_EFFORT_JS_MEMORY' | 'HARDWARE_KEYSTORE';
}

interface InternalKeySlot {
  handle: KeyHandle;
  devEntropyBytes: Uint8Array | null;
}

export interface RandomBytesSource {
  getRandomBytes(length: number): Uint8Array;
}

export class SecureRandomProvider implements RandomBytesSource {
  public getRandomBytes(length: number): Uint8Array {
    if (!Number.isInteger(length) || length <= 0 || length > 1024) {
      throw new CoreError(CoreErrorCode.INVALID_KEY, 'Requested random byte length out of bounds.');
    }
    const buf = new Uint8Array(length);
    const cryptoApi = globalThis.crypto;
    if (!cryptoApi || typeof cryptoApi.getRandomValues !== 'function') {
      throw new CoreError(
        CoreErrorCode.CRYPTO_UNAVAILABLE,
        'CSPRNG unavailable; refusing insecure Math.random() fallback.'
      );
    }
    cryptoApi.getRandomValues(buf);
    return buf;
  }
}

const WIREGUARD_BASE64_KEY_REGEX = /^[A-Za-z0-9+/]{43}=$/;

// Known Curve25519 low-order / degenerate 32-byte public key points (RFC 7748)
const KNOWN_LOW_ORDER_KEYS_BASE64: ReadonlySet<string> = new Set([
  'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=', // 0
  'AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=', // 1
  '4Ot6fDtBuK4WVuP68Z/EatoJjeucMrH9hmIFFl9JuAA=', // order 8
  '//////////////////////////////////////////8=', // p-1 class
]);

export function base64ToBytes(b64: string): Result<Uint8Array> {
  if (typeof b64 !== 'string' || !WIREGUARD_BASE64_KEY_REGEX.test(b64)) {
    return err(
      new CoreError(
        CoreErrorCode.INVALID_KEY,
        'Key must be a canonical 44-character base64-encoded 32-byte value (no whitespace).'
      )
    );
  }
  try {
    const binary = atob(b64);
    if (binary.length !== 32) {
      return err(new CoreError(CoreErrorCode.INVALID_KEY, 'Decoded key length must be exactly 32 bytes.'));
    }
    const out = new Uint8Array(32);
    for (let i = 0; i < 32; i += 1) {
      out[i] = binary.charCodeAt(i);
    }
    // Check canonical base64 re-encoding to prevent malleable padding bits
    let checkBin = '';
    for (let i = 0; i < out.length; i += 1) {
      checkBin += String.fromCharCode(out[i]);
    }
    if (btoa(checkBin) !== b64) {
      return err(
        new CoreError(CoreErrorCode.INVALID_KEY, 'Non-canonical base64 padding bits detected in key.')
      );
    }
    return ok(out);
  } catch {
    return err(new CoreError(CoreErrorCode.INVALID_KEY, 'Malformed base64 encoding in key material.'));
  }
}

export function validatePublicKey(publicKeyBase64: string): Result<string> {
  const decoded = base64ToBytes(publicKeyBase64);
  if (!decoded.ok) return decoded;

  const bytes = decoded.value;
  const allZero = bytes.every((b) => b === 0);
  const allFF = bytes.every((b) => b === 0xff);
  if (allZero || allFF || KNOWN_LOW_ORDER_KEYS_BASE64.has(publicKeyBase64)) {
    return err(
      new CoreError(CoreErrorCode.INVALID_KEY, 'Degenerate or low-order public key rejected.')
    );
  }
  return ok(publicKeyBase64);
}

export function bestEffortZeroize(buffer: Uint8Array | null): void {
  if (!buffer) return;
  buffer.fill(0);
}

export class KeyManagementEngine {
  private readonly slots = new Map<string, InternalKeySlot>();
  private readonly maxSlots: number;
  private readonly random: RandomBytesSource;
  private readonly diagnostics: DiagnosticsEngine;
  private activeKeyId: string | null = null;
  private versionCounter = 0;
  private simulateStorageFailure = false;

  constructor(options?: {
    random?: RandomBytesSource;
    diagnostics?: DiagnosticsEngine;
    maxSlots?: number;
  }) {
    this.random = options?.random ?? new SecureRandomProvider();
    this.diagnostics = options?.diagnostics ?? new DiagnosticsEngine();
    this.maxSlots = Math.max(4, Math.min(options?.maxSlots ?? 64, 256));
  }

  public setSimulateStorageFailure(fail: boolean): void {
    this.simulateStorageFailure = fail;
  }

  /**
   * Explicitly fails closed in JS runtimes: production WireGuard keys MUST
   * be generated and stored by the native Android/WireGuard backend.
   */
  public generateProductionKey(): Result<KeyHandle> {
    this.diagnostics.log(
      'SECURITY',
      'KeyManagementEngine',
      'Rejected production key generation inside JavaScript runtime; native backend required.'
    );
    return err(
      new CoreError(
        CoreErrorCode.CRYPTO_UNAVAILABLE,
        'Production X25519 key generation is NOT available in JS memory; requires native WireGuard backend / Android Keystore.'
      )
    );
  }

  /**
   * Allocates a strictly labeled DEVELOPMENT_SIMULATED entropy slot for
   * offline lifecycle testing (rotation, revocation, handle checks).
   * Does NOT convert secret bytes to JS strings and does NOT invent a fake
   * public key from random bytes.
   */
  public generateDevKeySlot(): Result<KeyHandle> {
    if (this.simulateStorageFailure) {
      this.diagnostics.log('ERROR', 'KeyManagementEngine', 'Simulated storage write failed.');
      return err(
        new CoreError(CoreErrorCode.STORAGE_FAILURE, 'Storage unavailable; key slot aborted.')
      );
    }

    if (this.slots.size >= this.maxSlots) {
      return err(
        new CoreError(CoreErrorCode.RESOURCE_LEAK, `Key slot cap (${this.maxSlots}) reached.`)
      );
    }

    let devEntropyBytes: Uint8Array;
    try {
      devEntropyBytes = this.random.getRandomBytes(32);
    } catch (rawErr) {
      return err(
        rawErr instanceof CoreError
          ? rawErr
          : new CoreError(CoreErrorCode.CRYPTO_UNAVAILABLE, 'CSPRNG failure during dev key slot allocation.')
      );
    }

    // Never convert secret bytes into an immutable JS string!
    this.versionCounter += 1;
    const keyId = `dev-key-v${this.versionCounter}`;
    const handle: KeyHandle = Object.freeze({
      keyId,
      version: this.versionCounter,
      environment: 'DEVELOPMENT_SIMULATED',
      algorithm: 'X25519_WIREGUARD',
      publicKeyBase64: null,
      publicKeyDerivationStatus: 'NOT_IMPLEMENTED_REQUIRES_NATIVE_X25519',
      createdAtMs: Date.now(),
      status: 'ACTIVE',
      zeroizationGuarantee: 'BEST_EFFORT_JS_MEMORY',
    });

    if (this.activeKeyId) {
      const prev = this.slots.get(this.activeKeyId);
      if (prev && prev.handle.status === 'ACTIVE') {
        prev.handle = Object.freeze({ ...prev.handle, status: 'ROTATED' });
        bestEffortZeroize(prev.devEntropyBytes);
        prev.devEntropyBytes = null;
      }
    }

    this.slots.set(keyId, { handle, devEntropyBytes });
    this.activeKeyId = keyId;

    this.diagnostics.log('INFO', 'KeyManagementEngine', `Created DEVELOPMENT_SIMULATED slot ${keyId}`, {
      version: handle.version,
      environment: handle.environment,
      publicKeyDerivationStatus: handle.publicKeyDerivationStatus,
      privateKey: REDACTED,
    });

    return ok(handle);
  }

  public rotateDevKey(): Result<KeyHandle> {
    const prevId = this.activeKeyId;
    const next = this.generateDevKeySlot();
    if (!next.ok) return next;
    this.diagnostics.log(
      'SECURITY',
      'KeyManagementEngine',
      `Rotated dev key slot from ${prevId ?? 'none'} to ${next.value.keyId}`
    );
    return next;
  }

  public revokeKey(keyId: string): Result<KeyHandle> {
    const slot = this.slots.get(keyId);
    if (!slot) {
      return err(new CoreError(CoreErrorCode.INVALID_KEY, `Unknown key handle: "${keyId}".`));
    }
    bestEffortZeroize(slot.devEntropyBytes);
    slot.devEntropyBytes = null;
    slot.handle = Object.freeze({ ...slot.handle, status: 'REVOKED' });
    if (this.activeKeyId === keyId) {
      this.activeKeyId = null;
    }
    this.diagnostics.log('SECURITY', 'KeyManagementEngine', `Revoked and best-effort zeroized ${keyId}`);
    return ok(slot.handle);
  }

  public getActiveHandle(): KeyHandle | null {
    if (!this.activeKeyId) return null;
    return this.slots.get(this.activeKeyId)?.handle ?? null;
  }

  public listHandles(): readonly KeyHandle[] {
    return Array.from(this.slots.values()).map((s) => s.handle);
  }

  public attemptExportPrivateKey(callerScope: string): Result<never> {
    this.diagnostics.log(
      'SECURITY',
      'KeyManagementEngine',
      'Denied private key export attempt.',
      { callerScope, result: 'DENIED' }
    );
    return err(
      new CoreError(
        CoreErrorCode.KEY_ACCESS_DENIED,
        'Private key material is never exportable across the core boundary.'
      )
    );
  }

  public verifyUsableHandle(keyId: string): Result<{ keyId: string; version: number; environment: KeyEnvironment }> {
    const slot = this.slots.get(keyId);
    if (!slot) {
      return err(new CoreError(CoreErrorCode.INVALID_KEY, `Key handle "${keyId}" not found.`));
    }
    if (slot.handle.status !== 'ACTIVE' || !slot.devEntropyBytes) {
      return err(
        new CoreError(CoreErrorCode.KEY_REVOKED, `Key "${keyId}" is ${slot.handle.status} and unusable.`)
      );
    }
    return ok({
      keyId: slot.handle.keyId,
      version: slot.handle.version,
      environment: slot.handle.environment,
    });
  }

  public destroyAll(): void {
    for (const slot of this.slots.values()) {
      bestEffortZeroize(slot.devEntropyBytes);
      slot.devEntropyBytes = null;
      slot.handle = Object.freeze({ ...slot.handle, status: 'REVOKED' });
    }
    this.activeKeyId = null;
  }

  public toSafeJSON(): Record<string, unknown> {
    return {
      activeKeyId: this.activeKeyId,
      keyCount: this.slots.size,
      note: 'No private key bytes or fake derived public keys are exposed.',
      handles: this.listHandles().map((h) => ({
        keyId: h.keyId,
        version: h.version,
        environment: h.environment,
        algorithm: h.algorithm,
        status: h.status,
        publicKeyDerivationStatus: h.publicKeyDerivationStatus,
        zeroizationGuarantee: h.zeroizationGuarantee,
      })),
    };
  }
}
