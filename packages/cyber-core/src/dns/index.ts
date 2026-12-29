/**
 * CIPHER-CORE — DNS Engine (Fail-Closed, No FNV-1a Claims)
 *
 * Enforces DNS-through-tunnel policy, validates IPv4/IPv6 resolver addresses,
 * handles timeouts/failures/corruption/tampering fail-closed, and uses SHA-256
 * via WebCrypto when checking optional digests (never claiming FNV-1a is secure).
 */

import { CoreError, CoreErrorCode, Result, err, ok } from '../errors.js';
import { canonicalizeJson, sha256Hex } from '../crypto/index.js';
import { parseIp } from '../routing/index.js';
import { TunnelState } from '../tunnel/index.js';

export interface DnsConfig {
  readonly resolvers: readonly string[];
  readonly dnsThroughTunnel: boolean;
  readonly timeoutMs: number;
  readonly cacheTtlSeconds: number;
  readonly strictDropOnFailure: boolean;
  readonly allowIpv6Resolvers: boolean;
  readonly sha256Digest?: string;
}

export type DnsEventType =
  | 'NORMAL'
  | 'TIMEOUT'
  | 'CORRUPT_RESPONSE'
  | 'UNREACHABLE'
  | 'CONFIG_TAMPERED'
  | 'NETWORK_SWITCH';

export interface DnsEvaluationResult {
  readonly allowed: boolean;
  readonly action: 'ROUTE_THROUGH_TUNNEL' | 'DROP_FAIL_CLOSED' | 'BLOCK_LEAK';
  readonly reason: string;
  readonly leakRiskDetected: boolean;
  readonly cacheCleared: boolean;
  readonly errorCode?: CoreErrorCode;
}

export const DEFAULT_DNS_CONFIG: DnsConfig = Object.freeze({
  resolvers: Object.freeze(['10.64.0.1']),
  dnsThroughTunnel: true,
  timeoutMs: 2_500,
  cacheTtlSeconds: 60,
  strictDropOnFailure: true,
  allowIpv6Resolvers: true,
});

export function canonicalDnsPayload(config: Omit<DnsConfig, 'sha256Digest'>): string {
  return canonicalizeJson({
    resolvers: [...config.resolvers],
    dnsThroughTunnel: config.dnsThroughTunnel,
    timeoutMs: config.timeoutMs,
    cacheTtlSeconds: config.cacheTtlSeconds,
    strictDropOnFailure: config.strictDropOnFailure,
    allowIpv6Resolvers: config.allowIpv6Resolvers,
  });
}

export async function attachDnsSha256Digest(
  config: Omit<DnsConfig, 'sha256Digest'>
): Promise<Result<DnsConfig>> {
  const digest = await sha256Hex(canonicalDnsPayload(config));
  if (!digest.ok) return digest;
  return ok(
    Object.freeze({
      ...config,
      resolvers: Object.freeze([...config.resolvers]),
      sha256Digest: digest.value,
    })
  );
}

export class DnsEngine {
  public validateConfig(config: DnsConfig): Result<DnsConfig> {
    if (!config || !Array.isArray(config.resolvers) || config.resolvers.length === 0) {
      return err(new CoreError(CoreErrorCode.INVALID_DNS, 'At least one DNS resolver IP is required.'));
    }
    if (config.resolvers.length > 4) {
      return err(new CoreError(CoreErrorCode.INVALID_DNS, 'Too many DNS resolvers (max 4).'));
    }

    const seen = new Set<string>();
    const normalized: string[] = [];
    for (const resolver of config.resolvers) {
      const parsed = parseIp(resolver);
      if (!parsed.ok) {
        return err(new CoreError(CoreErrorCode.INVALID_DNS, `Invalid DNS resolver IP: "${resolver}".`));
      }
      if (parsed.value.value === 0n) {
        return err(new CoreError(CoreErrorCode.INVALID_DNS, `Unspecified address "${resolver}" rejected.`));
      }
      if (parsed.value.family === 6 && !config.allowIpv6Resolvers) {
        return err(
          new CoreError(CoreErrorCode.INVALID_DNS, `IPv6 DNS resolver "${resolver}" disabled by policy.`)
        );
      }
      if (seen.has(parsed.value.normalized)) {
        return err(new CoreError(CoreErrorCode.INVALID_DNS, `Duplicate DNS resolver: "${resolver}".`));
      }
      seen.add(parsed.value.normalized);
      normalized.push(parsed.value.normalized);
    }

    if (!Number.isFinite(config.timeoutMs) || config.timeoutMs < 100 || config.timeoutMs > 15_000) {
      return err(new CoreError(CoreErrorCode.INVALID_DNS, 'DNS timeoutMs must be 100..15000 ms.'));
    }
    if (!Number.isInteger(config.cacheTtlSeconds) || config.cacheTtlSeconds < 0 || config.cacheTtlSeconds > 300) {
      return err(new CoreError(CoreErrorCode.INVALID_DNS, 'DNS cacheTtlSeconds must be 0..300.'));
    }

    return ok(Object.freeze({ ...config, resolvers: Object.freeze(normalized) }));
  }

  public async verifyDigest(config: DnsConfig): Promise<Result<DnsConfig>> {
    const valid = this.validateConfig(config);
    if (!valid.ok) return valid;
    if (!config.sha256Digest) {
      return ok(valid.value);
    }
    const actual = await sha256Hex(canonicalDnsPayload(config));
    if (!actual.ok) return actual;
    if (actual.value !== config.sha256Digest) {
      return err(
        new CoreError(
          CoreErrorCode.TAMPER_DETECTED,
          'DNS SHA-256 integrity digest mismatch; possible corruption or tampering.'
        )
      );
    }
    return ok(valid.value);
  }

  public evaluateQuery(
    config: DnsConfig,
    tunnelState: TunnelState,
    event: DnsEventType = 'NORMAL'
  ): DnsEvaluationResult {
    const validation = this.validateConfig(config);
    if (!validation.ok) {
      return {
        allowed: false,
        action: 'DROP_FAIL_CLOSED',
        reason: validation.error.message,
        leakRiskDetected: true,
        cacheCleared: true,
        errorCode: validation.error.code,
      };
    }

    if (event === 'CONFIG_TAMPERED') {
      return {
        allowed: false,
        action: 'DROP_FAIL_CLOSED',
        reason: 'DNS configuration tampering detected; dropping query and flushing cache.',
        leakRiskDetected: true,
        cacheCleared: true,
        errorCode: CoreErrorCode.TAMPER_DETECTED,
      };
    }

    if (event === 'NETWORK_SWITCH') {
      return {
        allowed: false,
        action: 'BLOCK_LEAK',
        reason: 'Network transition active; blocking DNS query to avoid non-tunnel resolver leak.',
        leakRiskDetected: true,
        cacheCleared: true,
        errorCode: CoreErrorCode.FAIL_CLOSED_BLOCK,
      };
    }

    if (!config.dnsThroughTunnel) {
      return {
        allowed: false,
        action: 'BLOCK_LEAK',
        reason: 'DNS-through-tunnel policy violated; external resolver queries blocked.',
        leakRiskDetected: true,
        cacheCleared: false,
        errorCode: CoreErrorCode.POLICY_VIOLATION,
      };
    }

    if (tunnelState !== TunnelState.CONNECTED) {
      return {
        allowed: false,
        action: 'BLOCK_LEAK',
        reason: `Tunnel is ${tunnelState}; blocking DNS query to prevent non-tunnel leak.`,
        leakRiskDetected: true,
        cacheCleared:
          tunnelState === TunnelState.DISCONNECTING ||
          tunnelState === TunnelState.DISCONNECTED ||
          tunnelState === TunnelState.RECONNECTING,
        errorCode: CoreErrorCode.FAIL_CLOSED_BLOCK,
      };
    }

    if (event === 'TIMEOUT' || event === 'UNREACHABLE' || event === 'CORRUPT_RESPONSE') {
      return {
        allowed: false,
        action: 'DROP_FAIL_CLOSED',
        reason: `DNS failure (${event}) with fail-closed policy; refusing fallback to system DNS.`,
        leakRiskDetected: false,
        cacheCleared: event === 'CORRUPT_RESPONSE',
        errorCode: CoreErrorCode.DNS_FAILURE,
      };
    }

    return {
      allowed: true,
      action: 'ROUTE_THROUGH_TUNNEL',
      reason: 'Tunnel CONNECTED and DNS policy satisfied; query routed to tunnel resolvers.',
      leakRiskDetected: false,
      cacheCleared: false,
    };
  }
}
