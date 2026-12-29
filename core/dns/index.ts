/**
 * AARAG VPN CORE — DNS Engine
 *
 * Enforces DNS-through-tunnel policy, validates IPv4/IPv6 resolver addresses,
 * handles timeouts/failures/response corruption/config tampering fail-closed,
 * and avoids logging DNS query domains (privacy by design).
 */

import { CoreError, CoreErrorCode, Result, err, ok } from '../errors';
import { computeConfigFingerprint } from '../policy';
import { parseIp } from '../routing';
import { TunnelState } from '../tunnel';

export interface DnsConfig {
  readonly resolvers: readonly string[];
  readonly dnsThroughTunnel: boolean;
  readonly timeoutMs: number;
  readonly cacheTtlSeconds: number;
  readonly strictDropOnFailure: boolean;
  readonly allowIpv6Resolvers: boolean;
  readonly integrityFingerprint?: string;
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
  resolvers: Object.freeze(['10.64.0.1']), // RFC 6598/private tunnel resolver placeholder for local policy tests
  dnsThroughTunnel: true,
  timeoutMs: 2_500,
  cacheTtlSeconds: 60,
  strictDropOnFailure: true,
  allowIpv6Resolvers: true,
});

export function signDnsConfig(config: Omit<DnsConfig, 'integrityFingerprint'>): DnsConfig {
  return Object.freeze({
    ...config,
    resolvers: Object.freeze([...config.resolvers]),
    integrityFingerprint: computeConfigFingerprint({
      resolvers: config.resolvers,
      dnsThroughTunnel: config.dnsThroughTunnel,
      timeoutMs: config.timeoutMs,
      cacheTtlSeconds: config.cacheTtlSeconds,
      strictDropOnFailure: config.strictDropOnFailure,
      allowIpv6Resolvers: config.allowIpv6Resolvers,
    }),
  });
}

export class DnsEngine {
  public validateConfig(config: DnsConfig): Result<DnsConfig> {
    if (!config || !Array.isArray(config.resolvers) || config.resolvers.length === 0) {
      return err(
        new CoreError(CoreErrorCode.INVALID_DNS, 'At least one DNS resolver address is required.')
      );
    }

    if (config.resolvers.length > 4) {
      return err(
        new CoreError(CoreErrorCode.INVALID_DNS, 'Too many DNS resolvers configured (max 4).')
      );
    }

    const seen = new Set<string>();
    const normalized: string[] = [];
    for (const resolver of config.resolvers) {
      const parsed = parseIp(resolver);
      if (!parsed.ok) {
        return err(
          new CoreError(CoreErrorCode.INVALID_DNS, `Invalid DNS resolver IP: "${resolver}".`)
        );
      }
      if (parsed.value.value === 0n) {
        return err(
          new CoreError(CoreErrorCode.INVALID_DNS, `Unspecified address "${resolver}" is invalid as DNS resolver.`)
        );
      }
      if (parsed.value.family === 6 && !config.allowIpv6Resolvers) {
        return err(
          new CoreError(
            CoreErrorCode.INVALID_DNS,
            `IPv6 DNS resolver "${resolver}" rejected while IPv6 resolvers are disabled.`
          )
        );
      }
      if (seen.has(parsed.value.normalized)) {
        return err(
          new CoreError(CoreErrorCode.INVALID_DNS, `Duplicate DNS resolver: "${resolver}".`)
        );
      }
      seen.add(parsed.value.normalized);
      normalized.push(parsed.value.normalized);
    }

    if (!Number.isFinite(config.timeoutMs) || config.timeoutMs < 100 || config.timeoutMs > 15_000) {
      return err(
        new CoreError(CoreErrorCode.INVALID_DNS, 'DNS timeoutMs must be between 100 and 15000 ms.')
      );
    }

    if (
      !Number.isInteger(config.cacheTtlSeconds) ||
      config.cacheTtlSeconds < 0 ||
      config.cacheTtlSeconds > 300
    ) {
      return err(
        new CoreError(CoreErrorCode.INVALID_DNS, 'DNS cacheTtlSeconds must be an integer between 0 and 300.')
      );
    }

    if (config.integrityFingerprint) {
      const expected = computeConfigFingerprint({
        resolvers: config.resolvers,
        dnsThroughTunnel: config.dnsThroughTunnel,
        timeoutMs: config.timeoutMs,
        cacheTtlSeconds: config.cacheTtlSeconds,
        strictDropOnFailure: config.strictDropOnFailure,
        allowIpv6Resolvers: config.allowIpv6Resolvers,
      });
      if (expected !== config.integrityFingerprint) {
        return err(
          new CoreError(
            CoreErrorCode.TAMPER_DETECTED,
            'DNS configuration integrity check failed; possible tampering detected.'
          )
        );
      }
    }

    return ok(
      Object.freeze({
        ...config,
        resolvers: Object.freeze(normalized),
      })
    );
  }

  /**
   * Evaluates whether a DNS query may proceed under the current tunnel state,
   * DNS policy, and runtime fault event. Never logs the queried domain name.
   */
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
        reason: 'DNS configuration tampering detected; blocking query and flushing cache.',
        leakRiskDetected: true,
        cacheCleared: true,
        errorCode: CoreErrorCode.TAMPER_DETECTED,
      };
    }

    if (event === 'NETWORK_SWITCH') {
      return {
        allowed: false,
        action: 'BLOCK_LEAK',
        reason: 'Network transition active; dropping DNS query to avoid ISP resolver leak.',
        leakRiskDetected: true,
        cacheCleared: true,
        errorCode: CoreErrorCode.FAIL_CLOSED_BLOCK,
      };
    }

    if (!config.dnsThroughTunnel) {
      return {
        allowed: false,
        action: 'BLOCK_LEAK',
        reason: 'DNS-through-tunnel policy violated; external resolver queries are blocked.',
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
          tunnelState === TunnelState.STOPPING ||
          tunnelState === TunnelState.DISCONNECTED ||
          tunnelState === TunnelState.RECONNECTING,
        errorCode: CoreErrorCode.FAIL_CLOSED_BLOCK,
      };
    }

    if (event === 'TIMEOUT' || event === 'UNREACHABLE' || event === 'CORRUPT_RESPONSE') {
      return {
        allowed: false,
        action: 'DROP_FAIL_CLOSED',
        reason: `DNS failure (${event}) with strict fail-closed policy; refusing fallback to system DNS.`,
        leakRiskDetected: false,
        cacheCleared: event === 'CORRUPT_RESPONSE',
        errorCode: CoreErrorCode.DNS_FAILURE,
      };
    }

    return {
      allowed: true,
      action: 'ROUTE_THROUGH_TUNNEL',
      reason: 'Tunnel CONNECTED and DNS integrity verified; routing query through tunnel resolvers.',
      leakRiskDetected: false,
      cacheCleared: false,
    };
  }
}
