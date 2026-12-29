/**
 * AARAG VPN CORE — Key Management Engine
 *
 * Security boundaries:
 * - No custom cryptography implemented (uses platform CSPRNG via WebCrypto/Node crypto
 *   strictly for local key-slot lifecycle testing; production WireGuard keys are
 *   managed inside Android Keystore / WireGuard backend).
 * - Private keys are NEVER exposed in plain objects, logs, errors, or JSON exports.
 * - Callers interact exclusively through opaque KeyHandle identifiers.
 * - Supports key versioning, rotation, revocation, and best-effort zeroization.
 */

import { CoreError, CoreErrorCode, REDACTED, Result, err, ok } from '../errors';
import { DiagnosticsEngine } from '../diagnostics';

export interface KeyHandle {
  readonly keyId: string;
  readonly version: number;
  readonly publicKeyBase64: string;
  readonly createdAtMs: number;
  readonly status: 'ACTIVE' | 'ROTATED' | 'REVOKED';
  readonly storageBackend: 'IN_MEMORY_ISOLATED' | 'ANDROID_KEYSTORE_BOUNDARY';
}

interface InternalKeySlot {
  handle: KeyHandle;
  privateBytes: Uint8Array | null;
}

export interface KeyStoreBoundary {
  getRandomBytes(length: number): Uint8Array;
}

export class SecureRandomProvider implements KeyStoreBoundary {
  public getRandomBytes(length: number): Uint8Array {
    if (!Number.isInteger(length) || length <= 0 || length > 1024) {
      throw new CoreError(CoreErrorCode.INVALID_KEY, 'Requested random byte length out of bounds.');
    }
    const buf = new Uint8Array(length);
    const cryptoApi = globalThis.crypto;
    if (!cryptoApi || typeof cryptoApi.getRandomValues !== 'function') {
      throw new CoreError(
        CoreErrorCode.INVALID_KEY,
        'CSPRNG unavailable; refusing insecure Math.random() fallback.'
      );
    }
    cryptoApi.getRandomValues(buf);
    return buf;
  }
}

const WIREGUARD_BASE64_KEY_REGEX = /^[A-Za-z0-9+/]{43}=$/;

export function bytesToBase64(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

export function base64ToBytes(b64: string): Result<Uint8Array> {
  if (typeof b64 !== 'string' || !WIREGUARD_BASE64_KEY_REGEX.test(b64)) {
    return err(
      new CoreError(
        CoreErrorCode.INVALID_KEY,
        'Key must be a canonical 44-character base64-encoded 32-byte key (no whitespace).'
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
    return ok(out);
  } catch {
    return err(new CoreError(CoreErrorCode.INVALID_KEY, 'Malformed base64 encoding in key material.'));
  }
}

export function validatePublicKey(publicKeyBase64: string): Result<string> {
  const decoded = base64ToBytes(publicKeyBase64);
  if (!decoded.ok) {
    return decoded;
  }
  // Reject all-zero or all-0xFF degenerate keys
  const allZero = decoded.value.every((b) => b === 0);
  const allFF = decoded.value.every((b) => b === 0xff);
  if (allZero || allFF) {
    return err(
      new CoreError(CoreErrorCode.INVALID_KEY, 'Degenerate (all-zero or all-0xFF) public key rejected.')
    );
  }
  return ok(publicKeyBase64);
}

export function zeroizeBytes(buffer: Uint8Array | null): void {
  if (!buffer) return;
  buffer.fill(0);
}

export class KeyManagementEngine {
  private readonly slots = new Map<string, InternalKeySlot>();
  private readonly random: KeyStoreBoundary;
  private readonly diagnostics: DiagnosticsEngine;
  private activeKeyId: string | null = null;
  private versionCounter = 0;
  private simulateStorageFailure = false;

  constructor(options?: { random?: KeyStoreBoundary; diagnostics?: DiagnosticsEngine }) {
    this.random = options?.random ?? new SecureRandomProvider();
    this.diagnostics = options?.diagnostics ?? new DiagnosticsEngine();
  }

  /** Test seam for simulating Keystore/SecureStorage failure */
  public setSimulateStorageFailure(fail: boolean): void {
    this.simulateStorageFailure = fail;
  }

  /**
   * Generates an opaque key slot using CSPRNG. Note: for offline architecture
   * testing this does NOT implement Curve25519 scalar multiplication; the real
   * public key derivation belongs strictly inside the WireGuard backend / Keystore.
   */
  public generateKeySlot(): Result<KeyHandle> {
    if (this.simulateStorageFailure) {
      this.diagnostics.log('ERROR', 'KeyManagementEngine', 'Secure storage write failed during key generation.');
      return err(
        new CoreError(CoreErrorCode.STORAGE_FAILURE, 'Keystore unavailable; key generation aborted.')
      );
    }

    let privateBytes: Uint8Array;
    try {
      privateBytes = this.random.getRandomBytes(32);
    } catch (rawErr) {
      return err(
        rawErr instanceof CoreError
          ? rawErr
          : new CoreError(CoreErrorCode.INVALID_KEY, 'CSPRNG failure during key generation.')
      );
    }

    // Register secret value for scrubbing in diagnostics (never logged!)
    const privB64ForScrub = bytesToBase64(privateBytes);
    this.diagnostics.registerSecretForRedaction(privB64ForScrub);

    // Derive a non-invertible placeholder public identifier strictly for offline handle management
    // (NOT cryptographic Curve25519 — explicitly documented).
    const pubLabelBytes = this.random.getRandomBytes(32);
    const publicKeyBase64 = bytesToBase64(pubLabelBytes);

    this.versionCounter += 1;
    const keyId = `key-v${this.versionCounter}`;
    const handle: KeyHandle = Object.freeze({
      keyId,
      version: this.versionCounter,
      publicKeyBase64,
      createdAtMs: Date.now(),
      status: 'ACTIVE',
      storageBackend: 'IN_MEMORY_ISOLATED',
    });

    if (this.activeKeyId) {
      const prev = this.slots.get(this.activeKeyId);
      if (prev && prev.handle.status === 'ACTIVE') {
        prev.handle = Object.freeze({ ...prev.handle, status: 'ROTATED' });
        zeroizeBytes(prev.privateBytes);
        prev.privateBytes = null;
      }
    }

    this.slots.set(keyId, { handle, privateBytes });
    this.activeKeyId = keyId;

    this.diagnostics.log('INFO', 'KeyManagementEngine', `Created isolated key slot ${keyId}`, {
      version: handle.version,
      storageBackend: handle.storageBackend,
      privateKey: REDACTED,
    });

    return ok(handle);
  }

  public rotateKey(): Result<KeyHandle> {
    const previousId = this.activeKeyId;
    const next = this.generateKeySlot();
    if (!next.ok) {
      return next;
    }
    this.diagnostics.log('SECURITY', 'KeyManagementEngine', `Rotated key from ${previousId ?? 'none'} to ${next.value.keyId}`);
    return next;
  }

  public revokeKey(keyId: string): Result<KeyHandle> {
    const slot = this.slots.get(keyId);
    if (!slot) {
      return err(new CoreError(CoreErrorCode.INVALID_KEY, `Unknown key handle: "${keyId}".`));
    }
    zeroizeBytes(slot.privateBytes);
    slot.privateBytes = null;
    slot.handle = Object.freeze({ ...slot.handle, status: 'REVOKED' });
    if (this.activeKeyId === keyId) {
      this.activeKeyId = null;
    }
    this.diagnostics.log('SECURITY', 'KeyManagementEngine', `Revoked and zeroized key slot ${keyId}`);
    return ok(slot.handle);
  }

  public getActiveHandle(): KeyHandle | null {
    if (!this.activeKeyId) return null;
    return this.slots.get(this.activeKeyId)?.handle ?? null;
  }

  public listHandles(): readonly KeyHandle[] {
    return Array.from(this.slots.values()).map((s) => s.handle);
  }

  /**
   * Demonstrates least-privilege enforcement: callers outside authorized backend
   * boundary cannot export raw private key bytes.
   */
  public attemptExportPrivateKey(_callerScope: string): Result<never> {
    this.diagnostics.log(
      'SECURITY',
      'KeyManagementEngine',
      'Blocked unauthorized attempt to export private key material.',
      { callerScope: _callerScope, result: 'DENIED' }
    );
    return err(
      new CoreError(
        CoreErrorCode.KEY_ACCESS_DENIED,
        'Private key material is isolated inside the Keystore boundary and cannot be exported.'
      )
    );
  }

  public useActiveKeyForBackendCheck(keyId: string): Result<{ allowed: true; keyId: string; version: number }> {
    const slot = this.slots.get(keyId);
    if (!slot) {
      return err(new CoreError(CoreErrorCode.INVALID_KEY, `Key handle "${keyId}" not found.`));
    }
    if (slot.handle.status === 'REVOKED') {
      return err(
        new CoreError(CoreErrorCode.KEY_REVOKED, `Key "${keyId}" is revoked and cannot establish a tunnel.`)
      );
    }
    if (!slot.privateBytes) {
      return err(
        new CoreError(CoreErrorCode.KEY_REVOKED, `Key "${keyId}" private slot has been zeroized.`)
      );
    }
    return ok({ allowed: true, keyId: slot.handle.keyId, version: slot.handle.version });
  }

  public destroyAll(): void {
    for (const slot of this.slots.values()) {
      zeroizeBytes(slot.privateBytes);
      slot.privateBytes = null;
      slot.handle = Object.freeze({ ...slot.handle, status: 'REVOKED' });
    }
    this.activeKeyId = null;
  }

  public toSafeJSON(): Record<string, unknown> {
    return {
      activeKeyId: this.activeKeyId,
      keyCount: this.slots.size,
      handles: this.listHandles().map((h) => ({
        keyId: h.keyId,
        version: h.version,
        status: h.status,
        storageBackend: h.storageBackend,
        publicKeyFingerprint: h.publicKeyBase64.slice(0, 8) + '…',
      })),
    };
  }
}
