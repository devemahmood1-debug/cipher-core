/**
 * CIPHER-CORE — Server Configuration & Trust Engine
 *
 * Security remediation:
 * - Eliminated non-cryptographic FNV-1a authenticity claims.
 * - Explicitly separates:
 *     1. Schema validation (endpoint/port/key format/MTU/no prototype keys)
 *     2. Cryptographic hashing (SHA-256 via WebCrypto — corruption check only)
 *     3. Digital signature verification (Ed25519 via WebCrypto against an
 *        explicit TrustRootStore — authenticity check)
 * - No hardcoded trust root! When `requireSignature: true` (secure default),
 *   unsigned configs, unknown signing keys, revoked keys, or bad signatures
 *   are REJECTED fail-closed.
 * - Untrusted imported JSON can NEVER self-assert `healthState: 'VERIFIED'`.
 */

import { CoreError, CoreErrorCode, Result, err, ok } from '../errors.js';
import { canonicalizeJson, sha256Hex, verifyEd25519Signature } from '../crypto/index.js';
import { validatePublicKey } from '../keys/index.js';
import { parseIp } from '../routing/index.js';

export type ServerHealthState = 'UNVERIFIED_OFFLINE' | 'UNREACHABLE' | 'DEGRADED' | 'VERIFIED';

export interface TrustedSigningKey {
  readonly keyId: string;
  readonly algorithm: 'Ed25519';
  readonly publicKeySpkiBase64: string;
  readonly status: 'ACTIVE' | 'REVOKED';
  readonly addedAtMs: number;
}

export interface ServerSignatureEnvelope {
  readonly keyId: string;
  readonly algorithm: 'Ed25519';
  readonly signatureBase64: string;
}

export interface ServerConfigPayload {
  readonly serverId: string;
  readonly country: string;
  readonly city: string;
  readonly endpoint: string;
  readonly publicKey: string;
  readonly protocol: 'WIREGUARD';
  readonly supportedIpVersions: readonly (4 | 6)[];
  readonly mtu: number;
  readonly configurationVersion: 1;
}

export interface ServerConfigRecord extends ServerConfigPayload {
  readonly healthState: ServerHealthState;
  readonly lastVerifiedTimestamp: number | null;
  readonly sha256Digest: string | null;
  readonly authenticityStatus: 'AUTHENTICATED_ED25519' | 'UNAUTHENTICATED_SCHEMA_ONLY';
  readonly signedByKeyId: string | null;
}

export class TrustRootStore {
  private readonly keys = new Map<string, TrustedSigningKey>();

  public addTrustedKey(key: Omit<TrustedSigningKey, 'status' | 'addedAtMs'>): Result<TrustedSigningKey> {
    if (!key.keyId || typeof key.keyId !== 'string' || !/^[a-zA-Z0-9._-]{3,64}$/.test(key.keyId)) {
      return err(new CoreError(CoreErrorCode.INVALID_KEY, 'Invalid signing keyId.'));
    }
    if (key.algorithm !== 'Ed25519') {
      return err(new CoreError(CoreErrorCode.INVALID_KEY, 'Only Ed25519 signing keys are accepted.'));
    }
    if (!key.publicKeySpkiBase64 || key.publicKeySpkiBase64.length < 32) {
      return err(new CoreError(CoreErrorCode.INVALID_KEY, 'Invalid Ed25519 SPKI public key.'));
    }
    const record: TrustedSigningKey = Object.freeze({
      keyId: key.keyId,
      algorithm: 'Ed25519',
      publicKeySpkiBase64: key.publicKeySpkiBase64,
      status: 'ACTIVE',
      addedAtMs: Date.now(),
    });
    this.keys.set(key.keyId, record);
    return ok(record);
  }

  public revokeKey(keyId: string): Result<TrustedSigningKey> {
    const existing = this.keys.get(keyId);
    if (!existing) {
      return err(new CoreError(CoreErrorCode.INVALID_KEY, `Unknown signing keyId "${keyId}".`));
    }
    const revoked: TrustedSigningKey = Object.freeze({ ...existing, status: 'REVOKED' });
    this.keys.set(keyId, revoked);
    return ok(revoked);
  }

  public getKey(keyId: string): TrustedSigningKey | null {
    return this.keys.get(keyId) ?? null;
  }

  public hasActiveTrustRoot(): boolean {
    for (const k of this.keys.values()) {
      if (k.status === 'ACTIVE') return true;
    }
    return false;
  }

  public listKeys(): readonly TrustedSigningKey[] {
    return Array.from(this.keys.values());
  }
}

const SERVER_ID_REGEX = /^[a-z0-9][a-z0-9-]{2,48}$/;
const HOSTNAME_REGEX =
  /^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$/;
const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

function hasForbiddenKeysRecursive(value: unknown, depth = 0): boolean {
  if (depth > 8 || value === null || typeof value !== 'object') return false;
  if (Array.isArray(value)) {
    return value.some((item) => hasForbiddenKeysRecursive(item, depth + 1));
  }
  for (const key of Object.keys(value as Record<string, unknown>)) {
    if (FORBIDDEN_KEYS.has(key)) return true;
    if (hasForbiddenKeysRecursive((value as Record<string, unknown>)[key], depth + 1)) return true;
  }
  return false;
}

export function parseEndpoint(endpoint: string): Result<{ host: string; port: number }> {
  if (typeof endpoint !== 'string' || endpoint.trim() !== endpoint || endpoint.length === 0) {
    return err(new CoreError(CoreErrorCode.INVALID_ENDPOINT, 'Endpoint must be a non-empty trimmed string.'));
  }
  if (/\s/.test(endpoint)) {
    return err(new CoreError(CoreErrorCode.INVALID_ENDPOINT, 'Endpoint must not contain whitespace.'));
  }

  let host: string;
  let portStr: string;

  if (endpoint.startsWith('[')) {
    const closeIdx = endpoint.indexOf(']');
    if (closeIdx === -1 || endpoint[closeIdx + 1] !== ':') {
      return err(new CoreError(CoreErrorCode.INVALID_ENDPOINT, `Malformed IPv6 endpoint: "${endpoint}".`));
    }
    host = endpoint.slice(1, closeIdx);
    portStr = endpoint.slice(closeIdx + 2);
    const v6 = parseIp(host);
    if (!v6.ok || v6.value.family !== 6) {
      return err(new CoreError(CoreErrorCode.INVALID_ENDPOINT, `Invalid IPv6 host in endpoint: "${endpoint}".`));
    }
  } else {
    const lastColon = endpoint.lastIndexOf(':');
    if (lastColon === -1 || endpoint.indexOf(':') !== lastColon) {
      return err(new CoreError(CoreErrorCode.INVALID_ENDPOINT, `Endpoint must use host:port format: "${endpoint}".`));
    }
    host = endpoint.slice(0, lastColon);
    portStr = endpoint.slice(lastColon + 1);
    const v4 = parseIp(host);
    if (!(v4.ok && v4.value.family === 4) && !HOSTNAME_REGEX.test(host)) {
      return err(new CoreError(CoreErrorCode.INVALID_ENDPOINT, `Invalid host or IPv4 in endpoint: "${endpoint}".`));
    }
  }

  if (!/^[1-9][0-9]{0,4}$/.test(portStr)) {
    return err(new CoreError(CoreErrorCode.INVALID_ENDPOINT, `Invalid port "${portStr}" in endpoint.`));
  }
  const port = Number(portStr);
  if (port < 1 || port > 65535) {
    return err(new CoreError(CoreErrorCode.INVALID_ENDPOINT, `Port ${port} out of range (1..65535).`));
  }

  return ok({ host, port });
}

export function extractCanonicalServerPayload(payload: ServerConfigPayload): string {
  return canonicalizeJson({
    serverId: payload.serverId,
    country: payload.country,
    city: payload.city,
    endpoint: payload.endpoint,
    publicKey: payload.publicKey,
    protocol: payload.protocol,
    supportedIpVersions: [...payload.supportedIpVersions].sort(),
    mtu: payload.mtu,
    configurationVersion: payload.configurationVersion,
  });
}

export function validateServerSchema(candidate: unknown): Result<{
  payload: ServerConfigPayload;
  signature: ServerSignatureEnvelope | null;
}> {
  if (!candidate || typeof candidate !== 'object' || Array.isArray(candidate)) {
    return err(new CoreError(CoreErrorCode.SERVER_INVALID, 'Server config must be a JSON object.'));
  }

  if (hasForbiddenKeysRecursive(candidate)) {
    return err(
      new CoreError(CoreErrorCode.TAMPER_DETECTED, 'Forbidden prototype key detected in server config.')
    );
  }

  const r = candidate as Record<string, unknown>;

  if (typeof r.serverId !== 'string' || !SERVER_ID_REGEX.test(r.serverId)) {
    return err(new CoreError(CoreErrorCode.SERVER_INVALID, `Invalid serverId: "${String(r.serverId)}".`));
  }
  if (typeof r.country !== 'string' || r.country.trim().length < 2 || r.country.length > 64) {
    return err(new CoreError(CoreErrorCode.SERVER_INVALID, 'Invalid country field.'));
  }
  if (typeof r.city !== 'string' || r.city.trim().length < 2 || r.city.length > 64) {
    return err(new CoreError(CoreErrorCode.SERVER_INVALID, 'Invalid city field.'));
  }
  if (typeof r.endpoint !== 'string') {
    return err(new CoreError(CoreErrorCode.INVALID_ENDPOINT, 'Endpoint must be a string.'));
  }
  const ep = parseEndpoint(r.endpoint);
  if (!ep.ok) return ep;

  if (typeof r.publicKey !== 'string') {
    return err(new CoreError(CoreErrorCode.INVALID_KEY, 'Server publicKey must be a string.'));
  }
  const pk = validatePublicKey(r.publicKey);
  if (!pk.ok) return pk;

  if (r.protocol !== 'WIREGUARD') {
    return err(
      new CoreError(CoreErrorCode.INVALID_PROTOCOL, `Unsupported protocol "${String(r.protocol)}"; expected WIREGUARD.`)
    );
  }
  if (
    !Array.isArray(r.supportedIpVersions) ||
    r.supportedIpVersions.length === 0 ||
    !r.supportedIpVersions.every((v) => v === 4 || v === 6)
  ) {
    return err(new CoreError(CoreErrorCode.SERVER_INVALID, 'supportedIpVersions must contain 4 and/or 6.'));
  }
  if (typeof r.mtu !== 'number' || !Number.isInteger(r.mtu) || r.mtu < 1280 || r.mtu > 1500) {
    return err(new CoreError(CoreErrorCode.INVALID_MTU, 'Server MTU must be between 1280 and 1500.'));
  }
  if (r.configurationVersion !== 1) {
    return err(new CoreError(CoreErrorCode.SERVER_INVALID, 'Incompatible configurationVersion; expected 1.'));
  }

  let signature: ServerSignatureEnvelope | null = null;
  if (r.signature !== undefined && r.signature !== null) {
    if (typeof r.signature !== 'object' || Array.isArray(r.signature)) {
      return err(new CoreError(CoreErrorCode.SIGNATURE_INVALID, 'Malformed signature envelope.'));
    }
    const sig = r.signature as Record<string, unknown>;
    if (
      typeof sig.keyId !== 'string' ||
      sig.algorithm !== 'Ed25519' ||
      typeof sig.signatureBase64 !== 'string'
    ) {
      return err(
        new CoreError(CoreErrorCode.SIGNATURE_INVALID, 'Signature envelope requires keyId, Ed25519 algorithm, and signatureBase64.')
      );
    }
    signature = Object.freeze({
      keyId: sig.keyId,
      algorithm: 'Ed25519',
      signatureBase64: sig.signatureBase64,
    });
  }

  const payload: ServerConfigPayload = Object.freeze({
    serverId: r.serverId,
    country: r.country.trim(),
    city: r.city.trim(),
    endpoint: r.endpoint,
    publicKey: r.publicKey,
    protocol: 'WIREGUARD',
    supportedIpVersions: Object.freeze(Array.from(new Set(r.supportedIpVersions)) as (4 | 6)[]),
    mtu: r.mtu,
    configurationVersion: 1,
  });

  return ok({ payload, signature });
}

export interface ServerImportOptions {
  /**
   * Secure default: TRUE. Rejects unsigned configs or configs missing a valid
   * Ed25519 signature from an active key in TrustRootStore.
   */
  readonly requireSignature?: boolean;
}

export class ServerConfigEngine {
  private readonly records = new Map<string, ServerConfigRecord>();
  private readonly trustStore: TrustRootStore;
  private readonly maxServers: number;

  constructor(trustStore: TrustRootStore = new TrustRootStore(), maxServers = 256) {
    this.trustStore = trustStore;
    this.maxServers = Math.max(1, maxServers);
  }

  public getTrustStore(): TrustRootStore {
    return this.trustStore;
  }

  public async importJson(
    rawJson: string,
    options?: ServerImportOptions
  ): Promise<Result<ServerConfigRecord>> {
    const requireSignature = options?.requireSignature ?? true;

    if (typeof rawJson !== 'string' || rawJson.length === 0 || rawJson.length > 16_384) {
      return err(new CoreError(CoreErrorCode.SERVER_INVALID, 'Server JSON must be 1..16384 chars.'));
    }
    if (this.records.size >= this.maxServers) {
      return err(new CoreError(CoreErrorCode.RESOURCE_LEAK, `Server store cap (${this.maxServers}) reached.`));
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(rawJson);
    } catch {
      return err(new CoreError(CoreErrorCode.SERVER_INVALID, 'Malformed JSON payload.'));
    }

    const schemaRes = validateServerSchema(parsed);
    if (!schemaRes.ok) return schemaRes;

    const { payload, signature } = schemaRes.value;

    // Reject duplicates before cryptographic work
    const dupCheck = this.checkDuplicates(payload);
    if (!dupCheck.ok) return dupCheck;

    const canonical = extractCanonicalServerPayload(payload);
    const digestRes = await sha256Hex(canonical);
    const sha256Digest = digestRes.ok ? digestRes.value : null;

    let authenticityStatus: ServerConfigRecord['authenticityStatus'] = 'UNAUTHENTICATED_SCHEMA_ONLY';
    let signedByKeyId: string | null = null;

    if (requireSignature) {
      if (!signature) {
        if (!this.trustStore.hasActiveTrustRoot()) {
          return err(
            new CoreError(
              CoreErrorCode.TRUST_ROOT_MISSING,
              'No active trusted signing key configured; authenticity verification is unavailable.'
            )
          );
        }
        return err(
          new CoreError(
            CoreErrorCode.SIGNATURE_REQUIRED,
            `Server config "${payload.serverId}" is unsigned; rejected under requireSignature=true.`
          )
        );
      }
      const key = this.trustStore.getKey(signature.keyId);
      if (key && key.status !== 'ACTIVE') {
        return err(
          new CoreError(
            CoreErrorCode.KEY_REVOKED,
            `Signing keyId "${signature.keyId}" has been revoked.`
          )
        );
      }
      if (!this.trustStore.hasActiveTrustRoot()) {
        return err(
          new CoreError(
            CoreErrorCode.TRUST_ROOT_MISSING,
            'No active trusted signing key configured; authenticity verification is unavailable.'
          )
        );
      }
      if (!key) {
        return err(
          new CoreError(
            CoreErrorCode.SIGNATURE_INVALID,
            `Unknown signing keyId "${signature.keyId}".`
          )
        );
      }

      const verifyRes = await verifyEd25519Signature(
        canonical,
        signature.signatureBase64,
        key.publicKeySpkiBase64
      );
      if (!verifyRes.ok) return verifyRes;
      if (!verifyRes.value) {
        return err(
          new CoreError(
            CoreErrorCode.SIGNATURE_INVALID,
            `Ed25519 signature verification failed for "${payload.serverId}".`
          )
        );
      }

      authenticityStatus = 'AUTHENTICATED_ED25519';
      signedByKeyId = key.keyId;
    }

    // Never trust imported `healthState: 'VERIFIED'`! Always force UNVERIFIED_OFFLINE.
    const record: ServerConfigRecord = Object.freeze({
      ...payload,
      healthState: 'UNVERIFIED_OFFLINE',
      lastVerifiedTimestamp: null,
      sha256Digest,
      authenticityStatus,
      signedByKeyId,
    });

    this.records.set(record.serverId, record);
    return ok(record);
  }

  public list(): readonly ServerConfigRecord[] {
    return Array.from(this.records.values());
  }

  public remove(serverId: string): boolean {
    return this.records.delete(serverId);
  }

  public clear(): void {
    this.records.clear();
  }

  private checkDuplicates(payload: ServerConfigPayload): Result<void> {
    if (this.records.has(payload.serverId)) {
      return err(
        new CoreError(CoreErrorCode.SERVER_DUPLICATE, `Duplicate serverId "${payload.serverId}" rejected.`)
      );
    }
    for (const existing of this.records.values()) {
      if (existing.endpoint === payload.endpoint) {
        return err(
          new CoreError(CoreErrorCode.SERVER_DUPLICATE, `Duplicate server endpoint "${payload.endpoint}" rejected.`)
        );
      }
      if (existing.publicKey === payload.publicKey) {
        return err(
          new CoreError(CoreErrorCode.SERVER_DUPLICATE, `Duplicate server publicKey for "${payload.serverId}".`)
        );
      }
    }
    return ok(undefined);
  }
}
