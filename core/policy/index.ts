/**
 * AARAG VPN CORE — Policy Engine (Secure-by-Default)
 *
 * All protections default ON. Disabling or loosening protections requires
 * explicit, auditable policy updates and cannot bypass core safety invariants.
 */

import { CoreError, CoreErrorCode, Result, err, ok } from '../errors';

export type TunnelMode = 'FULL_TUNNEL' | 'SPLIT_TUNNEL';
export type IpStackMode = 'DUAL_STACK' | 'IPV4_ONLY' | 'IPV6_ONLY';
export type DnsLeakMode = 'BLOCK_NON_TUNNEL' | 'STRICT_DROP_ON_FAILURE';

export interface CorePolicy {
  readonly schemaVersion: 1;
  readonly killSwitchEnabled: boolean;
  readonly failClosedOnError: boolean;
  readonly tunnelMode: TunnelMode;
  readonly ipStackMode: IpStackMode;
  readonly ipv4ProtectionEnabled: boolean;
  readonly ipv6ProtectionEnabled: boolean;
  readonly dnsThroughTunnel: boolean;
  readonly dnsLeakMode: DnsLeakMode;
  readonly blockDuringNetworkTransition: boolean;
  readonly allowLanBypass: boolean;
  readonly excludedApps: readonly string[];
  readonly maxReconnectAttempts: number;
  readonly handshakeTimeoutMs: number;
  readonly connectTimeoutMs: number;
  readonly mtu: number;
}

export const SECURE_DEFAULT_POLICY: CorePolicy = Object.freeze({
  schemaVersion: 1,
  killSwitchEnabled: true,
  failClosedOnError: true,
  tunnelMode: 'FULL_TUNNEL',
  ipStackMode: 'DUAL_STACK',
  ipv4ProtectionEnabled: true,
  ipv6ProtectionEnabled: true,
  dnsThroughTunnel: true,
  dnsLeakMode: 'STRICT_DROP_ON_FAILURE',
  blockDuringNetworkTransition: true,
  allowLanBypass: false,
  excludedApps: Object.freeze([]),
  maxReconnectAttempts: 6,
  handshakeTimeoutMs: 5_000,
  connectTimeoutMs: 12_000,
  mtu: 1280,
});

const APP_PACKAGE_PATTERN = /^[a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z][a-zA-Z0-9_]*)+$/;

export function validatePolicy(candidate: unknown): Result<CorePolicy> {
  if (!candidate || typeof candidate !== 'object' || Array.isArray(candidate)) {
    return err(new CoreError(CoreErrorCode.INVALID_CONFIG, 'Policy must be a non-null object.'));
  }

  const p = candidate as Record<string, unknown>;

  if (p.schemaVersion !== 1) {
    return err(
      new CoreError(CoreErrorCode.INVALID_CONFIG, 'Unsupported policy schemaVersion; expected 1.')
    );
  }

  const booleanFields: ReadonlyArray<keyof CorePolicy> = [
    'killSwitchEnabled',
    'failClosedOnError',
    'ipv4ProtectionEnabled',
    'ipv6ProtectionEnabled',
    'dnsThroughTunnel',
    'blockDuringNetworkTransition',
    'allowLanBypass',
  ];

  for (const field of booleanFields) {
    if (typeof p[field] !== 'boolean') {
      return err(
        new CoreError(CoreErrorCode.INVALID_CONFIG, `Policy field "${field}" must be boolean.`)
      );
    }
  }

  if (p.tunnelMode !== 'FULL_TUNNEL' && p.tunnelMode !== 'SPLIT_TUNNEL') {
    return err(new CoreError(CoreErrorCode.INVALID_CONFIG, 'Invalid tunnelMode value.'));
  }

  if (p.ipStackMode !== 'DUAL_STACK' && p.ipStackMode !== 'IPV4_ONLY' && p.ipStackMode !== 'IPV6_ONLY') {
    return err(new CoreError(CoreErrorCode.INVALID_CONFIG, 'Invalid ipStackMode value.'));
  }

  if (p.dnsLeakMode !== 'BLOCK_NON_TUNNEL' && p.dnsLeakMode !== 'STRICT_DROP_ON_FAILURE') {
    return err(new CoreError(CoreErrorCode.INVALID_CONFIG, 'Invalid dnsLeakMode value.'));
  }

  if (!p.failClosedOnError) {
    return err(
      new CoreError(
        CoreErrorCode.POLICY_VIOLATION,
        'Disabling failClosedOnError violates AARAG core security rules.'
      )
    );
  }

  if (p.killSwitchEnabled && !p.dnsThroughTunnel) {
    return err(
      new CoreError(
        CoreErrorCode.POLICY_VIOLATION,
        'Cannot disable dnsThroughTunnel while killSwitchEnabled is active.'
      )
    );
  }

  if (p.killSwitchEnabled && !p.blockDuringNetworkTransition) {
    return err(
      new CoreError(
        CoreErrorCode.POLICY_VIOLATION,
        'Cannot disable blockDuringNetworkTransition while killSwitchEnabled is active.'
      )
    );
  }

  if (!Array.isArray(p.excludedApps)) {
    return err(
      new CoreError(CoreErrorCode.INVALID_CONFIG, 'Policy field "excludedApps" must be an array.')
    );
  }

  if (p.tunnelMode === 'FULL_TUNNEL' && p.excludedApps.length > 0) {
    return err(
      new CoreError(
        CoreErrorCode.POLICY_VIOLATION,
        'App exclusions are forbidden in FULL_TUNNEL mode; switch explicitly to SPLIT_TUNNEL.'
      )
    );
  }

  const seenApps = new Set<string>();
  const normalizedApps: string[] = [];
  for (const app of p.excludedApps) {
    if (typeof app !== 'string' || !APP_PACKAGE_PATTERN.test(app)) {
      return err(
        new CoreError(CoreErrorCode.INVALID_CONFIG, `Invalid Android package identifier: "${String(app)}".`)
      );
    }
    const lower = app.toLowerCase();
    if (seenApps.has(lower)) {
      return err(
        new CoreError(CoreErrorCode.INVALID_CONFIG, `Duplicate excluded app entry: "${app}".`)
      );
    }
    seenApps.add(lower);
    normalizedApps.push(app);
  }

  if (
    typeof p.maxReconnectAttempts !== 'number' ||
    !Number.isInteger(p.maxReconnectAttempts) ||
    p.maxReconnectAttempts < 0 ||
    p.maxReconnectAttempts > 20
  ) {
    return err(
      new CoreError(CoreErrorCode.INVALID_CONFIG, 'maxReconnectAttempts must be an integer between 0 and 20.')
    );
  }

  if (
    typeof p.handshakeTimeoutMs !== 'number' ||
    !Number.isFinite(p.handshakeTimeoutMs) ||
    p.handshakeTimeoutMs < 100 ||
    p.handshakeTimeoutMs > 60_000
  ) {
    return err(
      new CoreError(CoreErrorCode.INVALID_CONFIG, 'handshakeTimeoutMs must be between 100 and 60000 ms.')
    );
  }

  if (
    typeof p.connectTimeoutMs !== 'number' ||
    !Number.isFinite(p.connectTimeoutMs) ||
    p.connectTimeoutMs < p.handshakeTimeoutMs ||
    p.connectTimeoutMs > 120_000
  ) {
    return err(
      new CoreError(
        CoreErrorCode.INVALID_CONFIG,
        'connectTimeoutMs must be >= handshakeTimeoutMs and <= 120000 ms.'
      )
    );
  }

  if (typeof p.mtu !== 'number' || !Number.isInteger(p.mtu) || p.mtu < 1280 || p.mtu > 1500) {
    return err(
      new CoreError(CoreErrorCode.INVALID_MTU, 'MTU must be an integer between 1280 (IPv6 min) and 1500.')
    );
  }

  return ok(
    Object.freeze({
      schemaVersion: 1,
      killSwitchEnabled: p.killSwitchEnabled as boolean,
      failClosedOnError: p.failClosedOnError as boolean,
      tunnelMode: p.tunnelMode as TunnelMode,
      ipStackMode: p.ipStackMode as IpStackMode,
      ipv4ProtectionEnabled: p.ipv4ProtectionEnabled as boolean,
      ipv6ProtectionEnabled: p.ipv6ProtectionEnabled as boolean,
      dnsThroughTunnel: p.dnsThroughTunnel as boolean,
      dnsLeakMode: p.dnsLeakMode as DnsLeakMode,
      blockDuringNetworkTransition: p.blockDuringNetworkTransition as boolean,
      allowLanBypass: p.allowLanBypass as boolean,
      excludedApps: Object.freeze(normalizedApps),
      maxReconnectAttempts: p.maxReconnectAttempts as number,
      handshakeTimeoutMs: p.handshakeTimeoutMs as number,
      connectTimeoutMs: p.connectTimeoutMs as number,
      mtu: p.mtu as number,
    })
  );
}

/**
 * Computes a deterministic non-cryptographic integrity fingerprint (FNV-1a 64-bit)
 * for tamper-detection checks inside offline configuration records.
 * NOTE: Not a substitute for HMAC/Ed25519 signature verification in production.
 */
export function computeConfigFingerprint(value: unknown): string {
  const canonical = stableStringify(value);
  let hash = 0xcbf29ce484222325n;
  const prime = 0x100000001b3n;
  const mask = 0xffffffffffffffffn;

  for (let i = 0; i < canonical.length; i += 1) {
    hash ^= BigInt(canonical.charCodeAt(i));
    hash = (hash * prime) & mask;
  }
  return hash.toString(16).padStart(16, '0');
}

function stableStringify(value: unknown): string {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((v) => stableStringify(v)).join(',')}]`;
  }
  const entries = Object.entries(value as Record<string, unknown>)
    .filter(([, v]) => v !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${stableStringify(v)}`).join(',')}}`;
}
